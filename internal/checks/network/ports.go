// Package network implements port and firewall audit checks.
package network

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/hardner/hardner/internal/check"
	"github.com/hardner/hardner/internal/finding"
	"github.com/hardner/hardner/internal/runner"
	"github.com/hardner/hardner/internal/standards"
)

// Listener is a parsed view of one open port.
type Listener struct {
	Proto   string // tcp / udp / tcp6 / udp6
	Local   string // address:port
	Address string
	Port    int
	Process string // "name",pid=NNN,fd=N (truncated)
	Public  bool
}

// commonPorts that are not flagged as "non-standard".
var commonPorts = map[int]string{
	22: "ssh", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 123: "ntp",
	143: "imap", 389: "ldap", 443: "https", 465: "smtps", 587: "submission",
	636: "ldaps", 993: "imaps", 995: "pop3s", 3306: "mysql", 5432: "postgres",
	5672: "amqp", 6379: "redis", 8080: "http-alt", 8443: "https-alt",
	9090: "prometheus", 9100: "node-exporter", 27017: "mongodb",
}

func parseSS(out string) []Listener {
	var listeners []Listener
	procRE := regexp.MustCompile(`users:\(\(([^)]+)\)\)`)
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		// Skip header.
		if fields[0] == "Netid" || fields[0] == "State" {
			continue
		}
		proto := fields[0]
		// In ss output the listen address is typically the 5th column for
		// listening sockets, but the column count varies between -tulnp variants.
		// Find a token containing ':' that looks like addr:port and isn't a peer.
		var local string
		for i := 3; i < len(fields); i++ {
			if strings.Contains(fields[i], ":") && !strings.HasPrefix(fields[i], "users:") {
				local = fields[i]
				break
			}
		}
		if local == "" {
			continue
		}
		addr, port := splitAddrPort(local)
		l := Listener{Proto: proto, Local: local, Address: addr, Port: port}
		if m := procRE.FindStringSubmatch(line); len(m) == 2 {
			l.Process = m[1]
		}
		l.Public = isPublicAddr(addr)
		listeners = append(listeners, l)
	}
	return listeners
}

func splitAddrPort(s string) (string, int) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return s, 0
	}
	port, _ := strconv.Atoi(s[i+1:])
	return s[:i], port
}

func isPublicAddr(a string) bool {
	switch a {
	case "0.0.0.0", "*", "::", "[::]", "":
		return true
	}
	if strings.HasPrefix(a, "127.") || a == "localhost" {
		return false
	}
	if a == "::1" || a == "[::1]" {
		return false
	}
	// Bound to a specific interface IP - still externally reachable on that interface.
	return true
}

func collectListeners(ctx context.Context, r runner.Runner) ([]Listener, string, error) {
	res, err := r.Run(ctx, "ss -tulnp 2>/dev/null")
	if err != nil {
		return nil, "", err
	}
	if res.ExitCode == 0 && strings.TrimSpace(res.Stdout) != "" {
		return parseSS(res.Stdout), res.Stdout, nil
	}
	res, err = r.Run(ctx, "netstat -tulnp 2>/dev/null")
	if err != nil {
		return nil, "", err
	}
	return parseSS(res.Stdout), res.Stdout, nil
}

type portsCheck struct{}

func (portsCheck) Meta() check.Metadata {
	return check.Metadata{
		ID:          "NET-001",
		Title:       "Open listening ports",
		Category:    finding.CategoryNetwork,
		Description: "Enumerates listening sockets, maps them to processes, and flags publicly bound services and non-standard ports.",
		Standards: []finding.Reference{
			standards.CIS("3.5", "Firewall Configuration"),
			standards.NIST("SC-7", "Boundary Protection"),
		},
	}
}

func (c portsCheck) Run(ctx context.Context, r runner.Runner) ([]finding.Finding, error) {
	listeners, raw, err := collectListeners(ctx, r)
	if err != nil {
		return nil, err
	}
	meta := c.Meta()
	if len(listeners) == 0 {
		return []finding.Finding{{
			ID:          meta.ID + "-EMPTY",
			CheckID:     meta.ID,
			Title:       "No listening sockets detected",
			Severity:    finding.SeverityInfo,
			Category:    meta.Category,
			Description: "ss/netstat returned no listening entries. This may indicate either a tightly hardened host or that the audit user lacks permission to see process owners.",
			Evidence:    raw,
			References:  meta.Standards,
		}}, nil
	}
	sort.Slice(listeners, func(i, j int) bool {
		if listeners[i].Public != listeners[j].Public {
			return listeners[i].Public
		}
		return listeners[i].Port < listeners[j].Port
	})
	var inv strings.Builder
	var public, nonStandard []Listener
	for _, l := range listeners {
		visibility := "local"
		if l.Public {
			visibility = "public"
			public = append(public, l)
		}
		svc := commonPorts[l.Port]
		if svc == "" {
			nonStandard = append(nonStandard, l)
		}
		fmt.Fprintf(&inv, "%-5s %-21s [%s] %s\n", l.Proto, l.Local, visibility, l.Process)
	}
	out := []finding.Finding{{
		ID:          meta.ID + "-INV",
		CheckID:     meta.ID,
		Title:       fmt.Sprintf("%d listening sockets (%d publicly exposed)", len(listeners), len(public)),
		Severity:    finding.SeverityInfo,
		Category:    meta.Category,
		Description: "Inventory of listening sockets with process attribution.",
		Evidence:    inv.String(),
		References:  meta.Standards,
	}}
	if len(public) > 0 {
		out = append(out, finding.Finding{
			ID:          meta.ID + "-PUBLIC",
			CheckID:     meta.ID,
			Title:       fmt.Sprintf("%d service(s) bound to public interfaces", len(public)),
			Severity:    finding.SeverityHigh,
			Category:    meta.Category,
			Description: "Each listed service is reachable from any interface (0.0.0.0 / ::). Confirm this is intentional; otherwise bind to localhost or restrict via firewall.",
			Risk:        "Publicly bound services maximise attack surface; one unauthenticated bug becomes internet-exploitable.",
			Evidence:    formatListeners(public),
			Remediation: finding.Remediation{
				Description: "Either reconfigure the service to bind to 127.0.0.1, or restrict access at the firewall layer.",
				Steps: []string{
					"Edit the service config to bind on 127.0.0.1.",
					"Or add a firewall rule: `ufw deny <port>/tcp` or `firewall-cmd --remove-port=<port>/tcp --permanent && firewall-cmd --reload`.",
				},
			},
			References: meta.Standards,
		})
	}
	if len(nonStandard) > 0 {
		out = append(out, finding.Finding{
			ID:          meta.ID + "-NSTD",
			CheckID:     meta.ID,
			Title:       fmt.Sprintf("%d listener(s) on non-standard ports", len(nonStandard)),
			Severity:    finding.SeverityLow,
			Category:    meta.Category,
			Description: "These ports are not in the common-services baseline. Non-standard ports are not inherently bad, but unexpected ones can indicate dev tools or implants left running.",
			Evidence:    formatListeners(nonStandard),
			Remediation: finding.Remediation{
				Description: "Verify each listener corresponds to a documented service.",
				Steps: []string{
					"Identify owning process: `ss -tulnp | grep :<port>`",
					"Confirm package owner: `dpkg -S` / `rpm -qf` on the binary path.",
				},
			},
			References: meta.Standards,
		})
	}
	return out, nil
}

func formatListeners(ls []Listener) string {
	var b strings.Builder
	for _, l := range ls {
		fmt.Fprintf(&b, "%s %s -> %s\n", l.Proto, l.Local, l.Process)
	}
	return b.String()
}

func init() { check.Register(portsCheck{}) }

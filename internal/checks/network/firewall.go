package network

import (
	"context"
	"strings"

	"github.com/hardner/hardner/internal/check"
	"github.com/hardner/hardner/internal/finding"
	"github.com/hardner/hardner/internal/runner"
	"github.com/hardner/hardner/internal/standards"
)

type firewallCheck struct{}

func (firewallCheck) Meta() check.Metadata {
	return check.Metadata{
		ID:          "NET-002",
		Title:       "Host firewall posture",
		Category:    finding.CategoryNetwork,
		Description: "Detects whether ufw, firewalld, or iptables/nftables is active and reports its high-level state.",
		Standards: []finding.Reference{
			standards.CIS("3.5", "Firewall Configuration"),
			standards.NIST("SC-7", "Boundary Protection"),
		},
	}
}

func (c firewallCheck) Run(ctx context.Context, r runner.Runner) ([]finding.Finding, error) {
	meta := c.Meta()
	type probe struct {
		name string
		cmd  string
	}
	probes := []probe{
		{"ufw", "ufw status verbose 2>/dev/null"},
		{"firewalld", "firewall-cmd --state 2>/dev/null && firewall-cmd --list-all 2>/dev/null"},
		{"nftables", "nft list ruleset 2>/dev/null | head -n 80"},
		{"iptables", "iptables -S 2>/dev/null | head -n 80"},
	}
	var ev strings.Builder
	var active []string
	for _, p := range probes {
		res, err := r.Run(ctx, p.cmd)
		if err != nil {
			continue
		}
		if res.ExitCode != 0 || strings.TrimSpace(res.Stdout) == "" {
			continue
		}
		ev.WriteString("# " + p.name + "\n")
		ev.WriteString(res.Stdout)
		ev.WriteString("\n")
		if firewallSeemsActive(p.name, res.Stdout) {
			active = append(active, p.name)
		}
	}
	if len(active) == 0 {
		return []finding.Finding{{
			ID:          meta.ID + "-NONE",
			CheckID:     meta.ID,
			Title:       "No active host firewall detected",
			Severity:    finding.SeverityHigh,
			Category:    meta.Category,
			Description: "Neither ufw, firewalld, nftables nor iptables appears to enforce any rules.",
			Risk:        "Without a host firewall the only barrier between your services and the network is the service itself. A misconfigured or vulnerable daemon is directly reachable.",
			Evidence:    ev.String(),
			Remediation: finding.Remediation{
				Description: "Enable a host firewall and apply a default-deny policy.",
				Steps: []string{
					"Debian/Ubuntu: `ufw default deny incoming && ufw allow ssh && ufw enable`",
					"RHEL/CentOS: `systemctl enable --now firewalld && firewall-cmd --set-default-zone=drop && firewall-cmd --permanent --add-service=ssh && firewall-cmd --reload`",
				},
				Bash:    "ufw default deny incoming && ufw allow ssh && ufw --force enable",
				Ansible: "- name: Enable ufw\n  community.general.ufw:\n    state: enabled\n    policy: deny",
			},
			References: meta.Standards,
		}}, nil
	}
	return []finding.Finding{{
		ID:          meta.ID + "-OK",
		CheckID:     meta.ID,
		Title:       "Host firewall is active: " + strings.Join(active, ", "),
		Severity:    finding.SeverityInfo,
		Category:    meta.Category,
		Description: "A host firewall was detected. Review the ruleset to confirm it matches policy.",
		Evidence:    ev.String(),
		References:  meta.Standards,
	}}, nil
}

func firewallSeemsActive(name, out string) bool {
	low := strings.ToLower(out)
	switch name {
	case "ufw":
		return strings.Contains(low, "status: active")
	case "firewalld":
		return strings.Contains(low, "running")
	case "nftables":
		return strings.Contains(low, "table ")
	case "iptables":
		// At least one rule beyond the empty defaults.
		count := 0
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, "-A ") {
				count++
			}
		}
		return count > 0
	}
	return false
}

func init() { check.Register(firewallCheck{}) }

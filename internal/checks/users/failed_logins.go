package users

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/hardner/hardner/internal/check"
	"github.com/hardner/hardner/internal/finding"
	"github.com/hardner/hardner/internal/runner"
	"github.com/hardner/hardner/internal/standards"
)

type failedLoginsCheck struct{}

func (failedLoginsCheck) Meta() check.Metadata {
	return check.Metadata{
		ID:          "USR-004",
		Title:       "Failed authentication attempts",
		Category:    finding.CategoryUsers,
		Description: "Counts failed SSH/login attempts in auth.log or secure log.",
		Standards: []finding.Reference{
			standards.CIS("4.2.1.2", "Ensure logging is configured"),
			standards.NIST("AU-6", "Audit Review, Analysis, and Reporting"),
		},
	}
}

// failedLoginThreshold above which a finding escalates from low -> high.
const failedLoginThreshold = 50

func (c failedLoginsCheck) Run(ctx context.Context, r runner.Runner) ([]finding.Finding, error) {
	logPaths := []string{"/var/log/auth.log", "/var/log/secure"}
	var combined strings.Builder
	var found bool
	for _, p := range logPaths {
		res, err := r.Run(ctx, fmt.Sprintf("test -r %s && grep -aE 'Failed password|authentication failure' %s 2>/dev/null | tail -n 500", p, p))
		if err != nil {
			continue
		}
		if res.ExitCode == 0 && strings.TrimSpace(res.Stdout) != "" {
			found = true
			combined.WriteString("# " + p + "\n")
			combined.WriteString(res.Stdout)
		}
	}
	meta := c.Meta()
	if !found {
		return []finding.Finding{{
			ID:          meta.ID + "-NONE",
			CheckID:     meta.ID,
			Title:       "No failed authentication attempts detected",
			Severity:    finding.SeverityInfo,
			Category:    meta.Category,
			Description: "Neither /var/log/auth.log nor /var/log/secure contained recent failed-login records (or both were unreadable).",
			References:  meta.Standards,
		}}, nil
	}
	byIP := map[string]int{}
	for _, line := range strings.Split(combined.String(), "\n") {
		ip := extractFromIP(line)
		if ip != "" {
			byIP[ip]++
		}
	}
	type ipCount struct {
		IP    string
		Count int
	}
	var top []ipCount
	for ip, n := range byIP {
		top = append(top, ipCount{ip, n})
	}
	sort.Slice(top, func(i, j int) bool { return top[i].Count > top[j].Count })
	if len(top) > 10 {
		top = top[:10]
	}
	total := 0
	for _, t := range top {
		total += t.Count
	}
	severity := finding.SeverityLow
	if total >= failedLoginThreshold {
		severity = finding.SeverityHigh
	} else if total >= failedLoginThreshold/2 {
		severity = finding.SeverityMedium
	}

	var ev strings.Builder
	ev.WriteString("Top sources by failed-login count (recent log window):\n")
	for _, t := range top {
		fmt.Fprintf(&ev, "  %5d  %s\n", t.Count, t.IP)
	}
	return []finding.Finding{{
		ID:          meta.ID + "-FAIL",
		CheckID:     meta.ID,
		Title:       fmt.Sprintf("%d failed authentication attempts observed (top sources shown)", total),
		Severity:    severity,
		Category:    meta.Category,
		Description: "Failed-login records were extracted from auth.log/secure and grouped by source IP.",
		Risk:        "Sustained failed logins from a single source indicate password spraying or brute-force attempts. Combined with PasswordAuthentication=yes on SSH, this raises the likelihood of account takeover.",
		Evidence:    ev.String(),
		Remediation: finding.Remediation{
			Description: "Throttle and alert on repeated failures; install fail2ban or sshguard; consider source IP allowlisting.",
			Steps: []string{
				"Install fail2ban: `apt-get install -y fail2ban` or `dnf install -y fail2ban`",
				"Enable & start: `systemctl enable --now fail2ban`",
				"Verify: `fail2ban-client status sshd`",
			},
			Bash:    "apt-get install -y fail2ban && systemctl enable --now fail2ban",
			Ansible: "- name: Install fail2ban\n  ansible.builtin.package:\n    name: fail2ban\n    state: present\n- name: Enable fail2ban\n  ansible.builtin.service:\n    name: fail2ban\n    state: started\n    enabled: true",
		},
		References: meta.Standards,
	}}, nil
}

// extractFromIP pulls the IP after "from " in an auth log line.
func extractFromIP(line string) string {
	idx := strings.Index(line, "from ")
	if idx < 0 {
		return ""
	}
	rest := line[idx+5:]
	// IP ends at next space.
	end := strings.IndexAny(rest, " \t")
	if end < 0 {
		end = len(rest)
	}
	ip := rest[:end]
	if ip == "" {
		return ""
	}
	return ip
}

func init() { check.Register(failedLoginsCheck{}) }

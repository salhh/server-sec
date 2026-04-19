// Package logs analyses recent auth logs for anomalies.
package logs

import (
	"context"
	"fmt"
	"strings"

	"github.com/hardner/hardner/internal/check"
	"github.com/hardner/hardner/internal/finding"
	"github.com/hardner/hardner/internal/runner"
	"github.com/hardner/hardner/internal/standards"
)

type authAnomaliesCheck struct{}

func (authAnomaliesCheck) Meta() check.Metadata {
	return check.Metadata{
		ID:          "LOG-001",
		Title:       "Authentication & privilege-escalation anomalies",
		Category:    finding.CategoryLogs,
		Description: "Counts sudo authentication failures and 'su' invocations by users outside wheel/sudo groups.",
		Standards: []finding.Reference{
			standards.CIS("4.2", "Configure Logging"),
			standards.NIST("AU-6", "Audit Review, Analysis, and Reporting"),
		},
	}
}

func (c authAnomaliesCheck) Run(ctx context.Context, r runner.Runner) ([]finding.Finding, error) {
	meta := c.Meta()
	logPaths := []string{"/var/log/auth.log", "/var/log/secure"}
	var combined string
	for _, p := range logPaths {
		res, err := r.Run(ctx, fmt.Sprintf("tail -n 5000 %s 2>/dev/null", p))
		if err == nil && res.ExitCode == 0 {
			combined += res.Stdout
		}
	}
	if combined == "" {
		// Try journalctl as fallback for systemd-based hosts.
		if res, err := r.Run(ctx, "journalctl --no-pager -n 5000 _COMM=sudo _COMM=su _COMM=sshd 2>/dev/null"); err == nil {
			combined = res.Stdout
		}
	}
	if combined == "" {
		return []finding.Finding{{
			ID: meta.ID + "-NOLOG", CheckID: meta.ID,
			Title:       "No auth logs accessible",
			Severity:    finding.SeverityInfo,
			Category:    meta.Category,
			Description: "Neither auth.log/secure nor journalctl returned any auth-related records.",
			References:  meta.Standards,
		}}, nil
	}
	var sudoFails, suEvents []string
	for _, line := range strings.Split(combined, "\n") {
		low := strings.ToLower(line)
		if strings.Contains(low, "sudo:") && (strings.Contains(low, "incorrect password attempt") || strings.Contains(low, "authentication failure") || strings.Contains(low, "user not in sudoers")) {
			sudoFails = append(sudoFails, line)
		}
		if strings.Contains(low, " su:") || strings.Contains(low, "su[") {
			if strings.Contains(low, "session opened") || strings.Contains(low, "authentication failure") {
				suEvents = append(suEvents, line)
			}
		}
	}
	out := []finding.Finding{}
	if len(sudoFails) > 0 {
		sev := finding.SeverityLow
		if len(sudoFails) > 20 {
			sev = finding.SeverityMedium
		}
		if len(sudoFails) > 100 {
			sev = finding.SeverityHigh
		}
		ev := strings.Join(tail(sudoFails, 30), "\n")
		out = append(out, finding.Finding{
			ID: meta.ID + "-SUDOFAIL", CheckID: meta.ID,
			Title:       fmt.Sprintf("%d sudo authentication failure(s) in recent logs", len(sudoFails)),
			Severity:    sev,
			Category:    meta.Category,
			Description: "Repeated sudo failures may indicate a user mistyping a password, an attacker probing for sudoers, or a misconfigured automation.",
			Risk:        "If unmonitored, sudo brute-force may eventually succeed against a weak password.",
			Evidence:    ev,
			Remediation: finding.Remediation{
				Description: "Investigate the offending users; consider tightening sudoers (NOPASSWD removal, requiretty), rate-limiting via PAM, or alerting via auditd.",
			},
			References: meta.Standards,
		})
	}
	if len(suEvents) > 0 {
		out = append(out, finding.Finding{
			ID: meta.ID + "-SU", CheckID: meta.ID,
			Title:       fmt.Sprintf("%d 'su' event(s) in recent logs", len(suEvents)),
			Severity:    finding.SeverityInfo,
			Category:    meta.Category,
			Description: "Snapshot of recent `su` invocations and failures for review.",
			Evidence:    strings.Join(tail(suEvents, 30), "\n"),
			References:  meta.Standards,
		})
	}
	if len(out) == 0 {
		out = append(out, finding.Finding{
			ID: meta.ID + "-OK", CheckID: meta.ID,
			Title:       "No auth anomalies in recent logs",
			Severity:    finding.SeverityInfo,
			Category:    meta.Category,
			References:  meta.Standards,
		})
	}
	return out, nil
}

func tail(xs []string, n int) []string {
	if len(xs) <= n {
		return xs
	}
	return xs[len(xs)-n:]
}

func init() { check.Register(authAnomaliesCheck{}) }

// Package persistence implements checks for cron jobs and systemd units that
// could provide an attacker (or operator) with footholds.
package persistence

import (
	"context"
	"fmt"
	"strings"

	"github.com/hardner/hardner/internal/check"
	"github.com/hardner/hardner/internal/finding"
	"github.com/hardner/hardner/internal/runner"
	"github.com/hardner/hardner/internal/standards"
)

type cronCheck struct{}

func (cronCheck) Meta() check.Metadata {
	return check.Metadata{
		ID:          "PER-001",
		Title:       "Scheduled tasks (cron)",
		Category:    finding.CategoryPersistence,
		Description: "Captures /etc/crontab, /etc/cron.*, and per-user crontabs.",
		Standards: []finding.Reference{
			standards.CIS("5.1", "Configure cron"),
			standards.NIST("CM-7", "Least Functionality"),
		},
	}
}

func (c cronCheck) Run(ctx context.Context, r runner.Runner) ([]finding.Finding, error) {
	meta := c.Meta()
	var ev strings.Builder

	// /etc/crontab
	if raw, err := r.ReadFile(ctx, "/etc/crontab"); err == nil {
		ev.WriteString("# /etc/crontab\n")
		ev.Write(raw)
		ev.WriteString("\n")
	}
	// /etc/cron.*
	if res, err := r.Run(ctx, "ls -la /etc/cron.* 2>/dev/null"); err == nil && strings.TrimSpace(res.Stdout) != "" {
		ev.WriteString("# /etc/cron.* listing\n")
		ev.WriteString(res.Stdout)
		ev.WriteString("\n")
	}
	if res, err := r.Run(ctx, "for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d; do for f in $d/*; do [ -f \"$f\" ] && echo \"### $f\" && cat -- \"$f\"; done; done 2>/dev/null"); err == nil {
		ev.WriteString("# /etc/cron.* contents\n")
		ev.WriteString(res.Stdout)
		ev.WriteString("\n")
	}
	// per-user crontabs
	if res, err := r.Run(ctx, "for u in $(cut -d: -f1 /etc/passwd); do crontab -l -u \"$u\" 2>/dev/null | sed \"s/^/$u: /\"; done"); err == nil && strings.TrimSpace(res.Stdout) != "" {
		ev.WriteString("# per-user crontabs\n")
		ev.WriteString(res.Stdout)
		ev.WriteString("\n")
	}

	if ev.Len() == 0 {
		return []finding.Finding{{
			ID: meta.ID + "-EMPTY", CheckID: meta.ID,
			Title:       "No cron jobs found",
			Severity:    finding.SeverityInfo,
			Category:    meta.Category,
			References:  meta.Standards,
		}}, nil
	}
	// World-writable cron files would be a high-severity finding; cheap check.
	var ww []string
	if res, err := r.Run(ctx, `find /etc/cron* -type f -perm -0002 2>/dev/null`); err == nil {
		for _, l := range strings.Split(res.Stdout, "\n") {
			if l = strings.TrimSpace(l); l != "" {
				ww = append(ww, l)
			}
		}
	}
	out := []finding.Finding{{
		ID: meta.ID + "-INV", CheckID: meta.ID,
		Title:       "Cron job inventory",
		Severity:    finding.SeverityInfo,
		Category:    meta.Category,
		Description: "Snapshot of system and per-user cron jobs for review.",
		Evidence:    ev.String(),
		References:  meta.Standards,
	}}
	if len(ww) > 0 {
		out = append(out, finding.Finding{
			ID: meta.ID + "-WW", CheckID: meta.ID,
			Title:       fmt.Sprintf("%d world-writable cron file(s)", len(ww)),
			Severity:    finding.SeverityCritical,
			Category:    meta.Category,
			Description: "Any user can edit the listed cron files; their commands run as the cron owner (often root).",
			Risk:        "Trivial root escalation: write a payload to the cron file and wait for the next tick.",
			Evidence:    strings.Join(ww, "\n"),
			Remediation: finding.Remediation{
				Description: "Restrict permissions on cron files.",
				Steps:       []string{"`chmod 600 <file>` and `chown root:root <file>`"},
				Bash:        "find /etc/cron* -type f -perm -0002 -exec chmod o-w {} +",
			},
			References: meta.Standards,
		})
	}
	return out, nil
}

func init() { check.Register(cronCheck{}) }

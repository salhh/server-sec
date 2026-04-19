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

type systemdCheck struct{}

func (systemdCheck) Meta() check.Metadata {
	return check.Metadata{
		ID:          "PER-002",
		Title:       "Enabled & running systemd units",
		Category:    finding.CategoryPersistence,
		Description: "Captures the set of systemd units enabled at boot and currently running.",
		Standards: []finding.Reference{
			standards.NIST("CM-7", "Least Functionality"),
		},
	}
}

func (c systemdCheck) Run(ctx context.Context, r runner.Runner) ([]finding.Finding, error) {
	meta := c.Meta()
	enabled, _ := r.Run(ctx, "systemctl list-unit-files --state=enabled --no-pager 2>/dev/null")
	running, _ := r.Run(ctx, "systemctl list-units --type=service --state=running --no-pager 2>/dev/null")
	timers, _ := r.Run(ctx, "systemctl list-timers --no-pager 2>/dev/null")
	if strings.TrimSpace(enabled.Stdout) == "" && strings.TrimSpace(running.Stdout) == "" {
		return []finding.Finding{{
			ID: meta.ID + "-NOSYSD", CheckID: meta.ID,
			Title:       "systemd not detected",
			Severity:    finding.SeverityInfo,
			Category:    meta.Category,
			References:  meta.Standards,
		}}, nil
	}
	enabledCount := strings.Count(enabled.Stdout, " enabled")
	runningCount := strings.Count(running.Stdout, "running ") + strings.Count(running.Stdout, " running")

	var ev strings.Builder
	fmt.Fprintf(&ev, "## Enabled units\n%s\n## Running services\n%s\n## Timers\n%s\n", enabled.Stdout, running.Stdout, timers.Stdout)
	return []finding.Finding{{
		ID: meta.ID + "-INV", CheckID: meta.ID,
		Title:       fmt.Sprintf("systemd: %d enabled units, %d running services", enabledCount, runningCount),
		Severity:    finding.SeverityInfo,
		Category:    meta.Category,
		Description: "Inventory for review. Disable services that are not required.",
		Evidence:    ev.String(),
		References:  meta.Standards,
	}}, nil
}

func init() { check.Register(systemdCheck{}) }

package users

import (
	"context"
	"fmt"
	"strings"

	"github.com/hardner/hardner/internal/check"
	"github.com/hardner/hardner/internal/finding"
	"github.com/hardner/hardner/internal/runner"
	"github.com/hardner/hardner/internal/standards"
)

type lastlogCheck struct{}

func (lastlogCheck) Meta() check.Metadata {
	return check.Metadata{
		ID:          "USR-003",
		Title:       "Recent login activity",
		Category:    finding.CategoryUsers,
		Description: "Captures lastlog and last output for evidence.",
		Standards: []finding.Reference{
			standards.NIST("AU-2", "Audit Events"),
		},
	}
}

func (c lastlogCheck) Run(ctx context.Context, r runner.Runner) ([]finding.Finding, error) {
	meta := c.Meta()
	var ev strings.Builder

	if res, err := r.Run(ctx, "lastlog 2>/dev/null | head -n 200"); err == nil && res.ExitCode == 0 {
		fmt.Fprintf(&ev, "## lastlog\n%s\n", res.Stdout)
	}
	if res, err := r.Run(ctx, "last -F -n 50 2>/dev/null"); err == nil && res.ExitCode == 0 {
		fmt.Fprintf(&ev, "## last -F -n 50\n%s\n", res.Stdout)
	}

	if ev.Len() == 0 {
		return nil, nil
	}
	return []finding.Finding{{
		ID:          meta.ID + "-INFO",
		CheckID:     meta.ID,
		Title:       "Recent login activity (lastlog/last)",
		Severity:    finding.SeverityInfo,
		Category:    meta.Category,
		Description: "Snapshot of recent successful logins for analyst review.",
		Evidence:    ev.String(),
		References:  meta.Standards,
	}}, nil
}

func init() { check.Register(lastlogCheck{}) }

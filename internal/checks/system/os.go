// Package system implements OS, kernel, SSH, MAC, patching, and filesystem
// permission checks.
package system

import (
	"context"
	"strings"

	"github.com/hardner/hardner/internal/check"
	"github.com/hardner/hardner/internal/finding"
	"github.com/hardner/hardner/internal/runner"
	"github.com/hardner/hardner/internal/standards"
)

type osReleaseCheck struct{}

func (osReleaseCheck) Meta() check.Metadata {
	return check.Metadata{
		ID:          "SYS-001",
		Title:       "OS release & kernel",
		Category:    finding.CategorySystem,
		Description: "Captures distribution, version, and kernel for context.",
		Standards: []finding.Reference{
			standards.NIST("CM-2", "Baseline Configuration"),
		},
	}
}

func (c osReleaseCheck) Run(ctx context.Context, r runner.Runner) ([]finding.Finding, error) {
	meta := c.Meta()
	var ev strings.Builder
	if raw, err := r.ReadFile(ctx, "/etc/os-release"); err == nil {
		ev.WriteString("# /etc/os-release\n")
		ev.Write(raw)
		ev.WriteString("\n")
	}
	if res, err := r.Run(ctx, "uname -a"); err == nil && res.ExitCode == 0 {
		ev.WriteString("# uname -a\n")
		ev.WriteString(res.Stdout)
	}
	return []finding.Finding{{
		ID:          meta.ID + "-INFO",
		CheckID:     meta.ID,
		Title:       "OS / kernel snapshot",
		Severity:    finding.SeverityInfo,
		Category:    meta.Category,
		Evidence:    ev.String(),
		References:  meta.Standards,
	}}, nil
}

func init() { check.Register(osReleaseCheck{}) }

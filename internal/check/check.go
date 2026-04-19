// Package check defines the Check interface implemented by every audit
// module, plus the global registry used by the CLI to discover and run them.
package check

import (
	"context"

	"github.com/hardner/hardner/internal/finding"
	"github.com/hardner/hardner/internal/runner"
)

// Metadata describes a check at registration time. It is consumed by the
// registry, the CLI (--only/--skip), and the report writers.
type Metadata struct {
	ID          string             // Stable identifier, e.g. "SSH-001"
	Title       string             // Short human-readable title
	Category    finding.Category   // Reporting bucket
	Description string             // What the check looks at
	Standards   []finding.Reference
}

// Check is implemented by every audit module.
type Check interface {
	Meta() Metadata
	Run(ctx context.Context, r runner.Runner) ([]finding.Finding, error)
}

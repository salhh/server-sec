//go:build windows

package runner

import (
	"context"
	"errors"

	"github.com/hardner/hardner/internal/audit"
)

// Local on Windows is a stub: hardner audits Linux hosts. Use SSH to scan
// remote Linux targets from a Windows control workstation.
type Local struct{ log *audit.Logger }

// NewLocal builds a no-op local runner that errors on use.
func NewLocal(log *audit.Logger) *Local { return &Local{log: log} }

// Target implements Runner.
func (l *Local) Target() string { return "local" }

// Close implements Runner.
func (l *Local) Close() error { return nil }

var errUnsupported = errors.New("local target is not supported on Windows; use --target ssh://...")

// Run implements Runner.
func (l *Local) Run(ctx context.Context, cmd string) (Result, error) {
	return Result{}, errUnsupported
}

// ReadFile implements Runner.
func (l *Local) ReadFile(ctx context.Context, path string) ([]byte, error) {
	return nil, errUnsupported
}

// Stat implements Runner.
func (l *Local) Stat(ctx context.Context, path string) (FileInfo, error) {
	return FileInfo{}, errUnsupported
}

// Hostname implements Runner.
func (l *Local) Hostname(ctx context.Context) (string, error) {
	return "", errUnsupported
}

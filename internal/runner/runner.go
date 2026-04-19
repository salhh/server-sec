// Package runner abstracts command execution and file access so that audit
// checks can run identically against a local host or a remote SSH target.
//
// All implementations are read-only: they expose Run/ReadFile/Stat/Hostname
// but no Write/Exec-as-root primitives. Every call is mirrored to the audit
// logger attached to the runner.
package runner

import (
	"context"
	"errors"
	"time"

	"github.com/hardner/hardner/internal/audit"
)

// Result captures the outcome of a command execution.
type Result struct {
	Stdout   string
	Stderr   string
	ExitCode int
	Duration time.Duration
}

// Trim returns Stdout with trailing whitespace removed; convenience helper
// used pervasively by checks.
func (r Result) Trim() string {
	s := r.Stdout
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r' || s[len(s)-1] == ' ' || s[len(s)-1] == '\t') {
		s = s[:len(s)-1]
	}
	return s
}

// FileInfo is a transport-neutral subset of os.FileInfo.
type FileInfo struct {
	Name    string
	Size    int64
	Mode    uint32 // unix permission bits + type bits
	ModTime time.Time
	IsDir   bool
	UID     int
	GID     int
}

// Runner is the contract every execution backend implements.
type Runner interface {
	// Run executes a command via /bin/sh -c and returns its result. A non-zero
	// exit code is NOT an error - it is reported in Result.ExitCode.
	Run(ctx context.Context, cmd string) (Result, error)
	// ReadFile reads the contents of an absolute path.
	ReadFile(ctx context.Context, path string) ([]byte, error)
	// Stat returns metadata about a path.
	Stat(ctx context.Context, path string) (FileInfo, error)
	// Hostname returns the audited host's hostname.
	Hostname(ctx context.Context) (string, error)
	// Target returns a human-readable identifier for the target ("local",
	// "ssh://user@host:22").
	Target() string
	// Close releases any underlying resources (SSH connections, etc).
	Close() error
}

// ErrNotFound is returned when a path does not exist on the target.
var ErrNotFound = errors.New("file not found")

// withAudit is shared boilerplate that records an exec call.
func withAudit(log *audit.Logger, cmd string, fn func() (Result, error)) (Result, error) {
	start := time.Now()
	res, err := fn()
	if log != nil {
		log.Exec(cmd, res.ExitCode, time.Since(start), err)
	}
	res.Duration = time.Since(start)
	return res, err
}

// Package audit provides an append-only JSONL audit log of every command and
// file read the tool performs, so an operator can later prove exactly what was
// touched on the audited host.
package audit

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// Entry represents a single audited action.
type Entry struct {
	Timestamp time.Time `json:"timestamp"`
	Target    string    `json:"target"`
	Action    string    `json:"action"` // "exec", "read", "stat", "connect"
	Command   string    `json:"command,omitempty"`
	Path      string    `json:"path,omitempty"`
	ExitCode  int       `json:"exit_code,omitempty"`
	DurationMS int64    `json:"duration_ms,omitempty"`
	Error     string    `json:"error,omitempty"`
}

// Logger writes audit entries to an io.Writer (typically a JSONL file).
// It is safe for concurrent use.
type Logger struct {
	mu     sync.Mutex
	w      io.Writer
	target string
	closer io.Closer
}

// New creates a Logger that writes JSONL to w. The target string identifies
// the host being audited (e.g. "local" or "ssh://user@host:22").
func New(w io.Writer, target string) *Logger {
	return &Logger{w: w, target: target}
}

// Open creates (or truncates) a file at path and returns a Logger wrapping it.
// Closing the Logger closes the underlying file.
func Open(path, target string) (*Logger, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	return &Logger{w: f, target: target, closer: f}, nil
}

// Close closes the underlying writer if it is closeable.
func (l *Logger) Close() error {
	if l.closer != nil {
		return l.closer.Close()
	}
	return nil
}

// Target returns the target identifier the logger was created with.
func (l *Logger) Target() string { return l.target }

// Write emits a single entry. Errors writing the log are returned but never
// fatal: the caller decides whether to abort the scan.
func (l *Logger) Write(e Entry) error {
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	if e.Target == "" {
		e.Target = l.target
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.w.Write(append(b, '\n')); err != nil {
		return err
	}
	return nil
}

// Exec records an exec action.
func (l *Logger) Exec(cmd string, exitCode int, dur time.Duration, err error) {
	e := Entry{Action: "exec", Command: cmd, ExitCode: exitCode, DurationMS: dur.Milliseconds()}
	if err != nil {
		e.Error = err.Error()
	}
	_ = l.Write(e)
}

// Read records a file read.
func (l *Logger) Read(path string, err error) {
	e := Entry{Action: "read", Path: path}
	if err != nil {
		e.Error = err.Error()
	}
	_ = l.Write(e)
}

// Stat records a stat call.
func (l *Logger) Stat(path string, err error) {
	e := Entry{Action: "stat", Path: path}
	if err != nil {
		e.Error = err.Error()
	}
	_ = l.Write(e)
}

// Connect records a target connection event.
func (l *Logger) Connect(err error) {
	e := Entry{Action: "connect"}
	if err != nil {
		e.Error = err.Error()
	}
	_ = l.Write(e)
}

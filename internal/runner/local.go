//go:build !windows

package runner

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"github.com/hardner/hardner/internal/audit"
)

// Local is a Runner that executes commands on the host the binary runs on.
type Local struct {
	log *audit.Logger
}

// NewLocal builds a local runner.
func NewLocal(log *audit.Logger) *Local {
	return &Local{log: log}
}

// Target implements Runner.
func (l *Local) Target() string { return "local" }

// Close implements Runner. Local runner holds no resources.
func (l *Local) Close() error { return nil }

// Run implements Runner.
func (l *Local) Run(ctx context.Context, cmd string) (Result, error) {
	return withAudit(l.log, cmd, func() (Result, error) {
		c := exec.CommandContext(ctx, "/bin/sh", "-c", cmd)
		var stdout, stderr bytes.Buffer
		c.Stdout = &stdout
		c.Stderr = &stderr
		err := c.Run()
		res := Result{Stdout: stdout.String(), Stderr: stderr.String()}
		if exitErr, ok := err.(*exec.ExitError); ok {
			if status, ok := exitErr.Sys().(syscall.WaitStatus); ok {
				res.ExitCode = status.ExitStatus()
			} else {
				res.ExitCode = exitErr.ExitCode()
			}
			err = nil
		} else if err != nil {
			return res, err
		}
		return res, nil
	})
}

// ReadFile implements Runner.
func (l *Local) ReadFile(ctx context.Context, path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if l.log != nil {
		l.log.Read(path, err)
	}
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return b, nil
}

// Stat implements Runner.
func (l *Local) Stat(ctx context.Context, path string) (FileInfo, error) {
	fi, err := os.Stat(path)
	if l.log != nil {
		l.log.Stat(path, err)
	}
	if err != nil {
		if os.IsNotExist(err) {
			return FileInfo{}, ErrNotFound
		}
		return FileInfo{}, err
	}
	out := FileInfo{
		Name:    fi.Name(),
		Size:    fi.Size(),
		Mode:    uint32(fi.Mode()),
		ModTime: fi.ModTime(),
		IsDir:   fi.IsDir(),
	}
	if sys, ok := fi.Sys().(*syscall.Stat_t); ok {
		out.UID = int(sys.Uid)
		out.GID = int(sys.Gid)
	}
	return out, nil
}

// Hostname implements Runner.
func (l *Local) Hostname(ctx context.Context) (string, error) {
	h, err := os.Hostname()
	if err != nil {
		return "", fmt.Errorf("hostname: %w", err)
	}
	return h, nil
}

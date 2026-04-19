// Package users implements audit checks for accounts, authentication, and SSH
// authorized_keys enumeration.
package users

import (
	"context"
	"strconv"
	"strings"

	"github.com/hardner/hardner/internal/runner"
)

// passwdEntry models a parsed /etc/passwd row.
type passwdEntry struct {
	Name  string
	UID   int
	GID   int
	GECOS string
	Home  string
	Shell string
}

// loginShells lists shells we consider "interactive". A user with one of these
// shells is treated as a human/login account; anything else (nologin, false,
// sync, etc.) is considered a system account.
var loginShells = map[string]bool{
	"/bin/bash":     true,
	"/bin/sh":       true,
	"/bin/zsh":      true,
	"/bin/ksh":      true,
	"/bin/dash":     true,
	"/bin/tcsh":     true,
	"/bin/csh":      true,
	"/usr/bin/bash": true,
	"/usr/bin/zsh":  true,
	"/usr/bin/sh":   true,
	"/usr/bin/fish": true,
}

// IsLoginShell reports whether the given shell path looks like an interactive shell.
func IsLoginShell(shell string) bool {
	if loginShells[shell] {
		return true
	}
	low := strings.ToLower(shell)
	if strings.HasSuffix(low, "/nologin") || strings.HasSuffix(low, "/false") || strings.HasSuffix(low, "/sync") || strings.HasSuffix(low, "/halt") || strings.HasSuffix(low, "/shutdown") || strings.HasSuffix(low, "/true") {
		return false
	}
	return true
}

// readPasswd loads and parses /etc/passwd from the target.
func readPasswd(ctx context.Context, r runner.Runner) ([]passwdEntry, string, error) {
	raw, err := r.ReadFile(ctx, "/etc/passwd")
	if err != nil {
		return nil, "", err
	}
	text := string(raw)
	out := parsePasswd(text)
	return out, text, nil
}

func parsePasswd(text string) []passwdEntry {
	var out []passwdEntry
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 7 {
			continue
		}
		uid, _ := strconv.Atoi(parts[2])
		gid, _ := strconv.Atoi(parts[3])
		out = append(out, passwdEntry{
			Name:  parts[0],
			UID:   uid,
			GID:   gid,
			GECOS: parts[4],
			Home:  parts[5],
			Shell: parts[6],
		})
	}
	return out
}

package users

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/hardner/hardner/internal/check"
	"github.com/hardner/hardner/internal/finding"
	"github.com/hardner/hardner/internal/runner"
	"github.com/hardner/hardner/internal/standards"
)

type shellsCheck struct{}

func (shellsCheck) Meta() check.Metadata {
	return check.Metadata{
		ID:          "USR-002",
		Title:       "Inventory of users with interactive shells",
		Category:    finding.CategoryUsers,
		Description: "Lists every account whose login shell is interactive and distinguishes system from human users by UID range.",
		Standards: []finding.Reference{
			standards.CIS("5.4.2", "Ensure system accounts are secured"),
			standards.NIST("AC-2", "Account Management"),
		},
	}
}

func (c shellsCheck) Run(ctx context.Context, r runner.Runner) ([]finding.Finding, error) {
	entries, _, err := readPasswd(ctx, r)
	if err != nil {
		return nil, err
	}
	var humans, systemWithShell []passwdEntry
	for _, e := range entries {
		if !IsLoginShell(e.Shell) {
			continue
		}
		if e.UID >= 1000 {
			humans = append(humans, e)
		} else if e.Name != "root" {
			systemWithShell = append(systemWithShell, e)
		}
	}
	meta := c.Meta()
	out := []finding.Finding{{
		ID:          meta.ID + "-INV",
		CheckID:     meta.ID,
		Title:       fmt.Sprintf("%d human accounts with interactive shells", len(humans)),
		Severity:    finding.SeverityInfo,
		Category:    meta.Category,
		Description: "Inventory of accounts with UID >= 1000 and a login shell.",
		Evidence:    formatUsers(humans),
		References:  meta.Standards,
	}}
	if len(systemWithShell) > 0 {
		out = append(out, finding.Finding{
			ID:          meta.ID + "-SYS",
			CheckID:     meta.ID,
			Title:       fmt.Sprintf("%d system accounts have an interactive shell", len(systemWithShell)),
			Severity:    finding.SeverityMedium,
			Category:    meta.Category,
			Description: "System accounts (UID < 1000) should typically use /usr/sbin/nologin or /bin/false.",
			Risk:        "An interactive shell on a service account widens the attack surface: if the service is compromised, the attacker may be able to log in or pivot interactively.",
			Evidence:    formatUsers(systemWithShell),
			Remediation: finding.Remediation{
				Description: "Disable interactive login on each system account that does not need it.",
				Steps: []string{
					"For each account: `usermod -s /usr/sbin/nologin <user>`",
					"Verify with: `getent passwd <user>`",
				},
				Bash:    bashDisableShells(systemWithShell),
				Ansible: ansibleDisableShells(systemWithShell),
			},
			References: meta.Standards,
		})
	}
	return out, nil
}

func formatUsers(es []passwdEntry) string {
	sort.Slice(es, func(i, j int) bool { return es[i].Name < es[j].Name })
	var b strings.Builder
	for _, e := range es {
		fmt.Fprintf(&b, "%s (uid=%d, shell=%s, home=%s)\n", e.Name, e.UID, e.Shell, e.Home)
	}
	return b.String()
}

func bashDisableShells(es []passwdEntry) string {
	var b strings.Builder
	for _, e := range es {
		fmt.Fprintf(&b, "usermod -s /usr/sbin/nologin %s\n", e.Name)
	}
	return b.String()
}

func ansibleDisableShells(es []passwdEntry) string {
	names := make([]string, len(es))
	for i, e := range es {
		names[i] = e.Name
	}
	return "- name: Disable interactive shell on system accounts\n  ansible.builtin.user:\n    name: \"{{ item }}\"\n    shell: /usr/sbin/nologin\n  loop: " + fmt.Sprintf("%q", names)
}

func init() { check.Register(shellsCheck{}) }

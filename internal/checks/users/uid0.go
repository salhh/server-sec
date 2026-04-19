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

type uid0Check struct{}

func (uid0Check) Meta() check.Metadata {
	return check.Metadata{
		ID:          "USR-001",
		Title:       "Multiple accounts with UID 0",
		Category:    finding.CategoryUsers,
		Description: "Identifies any non-root account that shares UID 0, which grants full root privileges.",
		Standards: []finding.Reference{
			standards.CIS("6.2.6", "Ensure root is the only UID 0 account"),
			standards.NIST("AC-6", "Least Privilege"),
		},
	}
}

func (c uid0Check) Run(ctx context.Context, r runner.Runner) ([]finding.Finding, error) {
	entries, _, err := readPasswd(ctx, r)
	if err != nil {
		return nil, err
	}
	var uid0 []string
	for _, e := range entries {
		if e.UID == 0 {
			uid0 = append(uid0, e.Name)
		}
	}
	meta := c.Meta()
	if len(uid0) <= 1 {
		return []finding.Finding{{
			ID:          meta.ID + "-OK",
			CheckID:     meta.ID,
			Title:       "Only root holds UID 0",
			Severity:    finding.SeverityInfo,
			Category:    meta.Category,
			Description: "No additional UID 0 accounts were found.",
			Evidence:    "uid 0 accounts: " + strings.Join(uid0, ","),
			References:  meta.Standards,
		}}, nil
	}
	extras := make([]string, 0, len(uid0)-1)
	for _, n := range uid0 {
		if n != "root" {
			extras = append(extras, n)
		}
	}
	return []finding.Finding{{
		ID:          meta.ID + "-EXTRA",
		CheckID:     meta.ID,
		Title:       fmt.Sprintf("Non-root accounts with UID 0: %s", strings.Join(extras, ", ")),
		Severity:    finding.SeverityCritical,
		Category:    meta.Category,
		Description: "More than one account in /etc/passwd has UID 0. Any such account is functionally root.",
		Risk:        "An attacker compromising any UID 0 account gains full system control with no privilege boundary. Backdoor accounts are commonly inserted this way.",
		Evidence:    "uid 0 accounts: " + strings.Join(uid0, ","),
		Remediation: finding.Remediation{
			Description: "Investigate the legitimacy of each extra UID 0 account; demote or delete unneeded accounts.",
			Steps: []string{
				"Confirm the account is unauthorised: `getent passwd " + extras[0] + "`",
				"If unwanted, lock then remove: `usermod -L " + extras[0] + " && userdel -r " + extras[0] + "`",
				"If legitimate but should not be root, change UID: `usermod -u <new-uid> " + extras[0] + "` and re-chown its files.",
			},
			Bash:    "for u in " + strings.Join(extras, " ") + "; do usermod -L \"$u\"; done",
			Ansible: "- name: Lock extra UID 0 accounts\n  ansible.builtin.user:\n    name: \"{{ item }}\"\n    password_lock: true\n  loop: " + fmt.Sprintf("%q", extras),
		},
		References: meta.Standards,
	}}, nil
}

func init() { check.Register(uid0Check{}) }

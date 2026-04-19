package system

import (
	"context"
	"fmt"
	"strings"

	"github.com/hardner/hardner/internal/check"
	"github.com/hardner/hardner/internal/finding"
	"github.com/hardner/hardner/internal/runner"
	"github.com/hardner/hardner/internal/standards"
)

// Heavy `find` invocations are bounded with -xdev (single filesystem) and a
// 30-second timeout to avoid hanging the scan on enormous mounts.

const findTimeout = "timeout 30 "

type worldWritableCheck struct{}

func (worldWritableCheck) Meta() check.Metadata {
	return check.Metadata{
		ID:          "SYS-005",
		Title:       "World-writable files",
		Category:    finding.CategorySystem,
		Description: "Lists files writable by any user on the root filesystem (excluding sticky-bit dirs like /tmp).",
		Standards: []finding.Reference{
			standards.CIS("6.1.10", "Ensure no world-writable files exist"),
			standards.NIST("AC-3", "Access Enforcement"),
		},
	}
}

func (c worldWritableCheck) Run(ctx context.Context, r runner.Runner) ([]finding.Finding, error) {
	meta := c.Meta()
	res, err := r.Run(ctx, findTimeout+`find / -xdev -type f -perm -0002 ! -perm -1000 2>/dev/null | head -n 200`)
	if err != nil {
		return nil, err
	}
	files := splitNonEmpty(res.Stdout)
	if len(files) == 0 {
		return []finding.Finding{{
			ID: meta.ID + "-OK", CheckID: meta.ID,
			Title:       "No world-writable files found on root filesystem",
			Severity:    finding.SeverityInfo,
			Category:    meta.Category,
			References:  meta.Standards,
		}}, nil
	}
	return []finding.Finding{{
		ID: meta.ID + "-WW", CheckID: meta.ID,
		Title:       fmt.Sprintf("%d world-writable file(s) detected", len(files)),
		Severity:    finding.SeverityHigh,
		Category:    meta.Category,
		Description: "World-writable files allow any user to modify their contents.",
		Risk:        "If a world-writable file is sourced by a privileged process (init script, cron job), an unprivileged attacker can escalate to its privilege level.",
		Evidence:    strings.Join(files, "\n"),
		Remediation: finding.Remediation{
			Description: "Remove world-write permission from each file unless explicitly required.",
			Steps:       []string{"`chmod o-w <path>` for each file"},
			Bash:        `find / -xdev -type f -perm -0002 ! -perm -1000 -exec chmod o-w {} +`,
		},
		References: meta.Standards,
	}}, nil
}

type suidCheck struct{}

func (suidCheck) Meta() check.Metadata {
	return check.Metadata{
		ID:          "SYS-006",
		Title:       "SUID/SGID binaries inventory",
		Category:    finding.CategorySystem,
		Description: "Lists SUID/SGID binaries on the root filesystem; flags entries outside a baseline allowlist.",
		Standards: []finding.Reference{
			standards.CIS("6.1.13", "Audit SUID executables"),
			standards.NIST("CM-6", "Configuration Settings"),
		},
	}
}

// expectedSUID basenames present on most distributions.
var expectedSUID = map[string]bool{
	"su": true, "sudo": true, "passwd": true, "newgrp": true, "chage": true,
	"chsh": true, "chfn": true, "gpasswd": true, "mount": true, "umount": true,
	"ping": true, "ping6": true, "su.util-linux": true,
	"ssh-keysign": true, "pkexec": true, "fusermount": true, "fusermount3": true,
	"unix_chkpwd": true, "vmware-user-suid-wrapper": true,
}

func (c suidCheck) Run(ctx context.Context, r runner.Runner) ([]finding.Finding, error) {
	meta := c.Meta()
	res, err := r.Run(ctx, findTimeout+`find / -xdev -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null | head -n 500`)
	if err != nil {
		return nil, err
	}
	all := splitNonEmpty(res.Stdout)
	var unexpected []string
	for _, p := range all {
		base := basename(p)
		if !expectedSUID[base] {
			unexpected = append(unexpected, p)
		}
	}
	out := []finding.Finding{{
		ID: meta.ID + "-INV", CheckID: meta.ID,
		Title:       fmt.Sprintf("%d SUID/SGID binary(ies) found", len(all)),
		Severity:    finding.SeverityInfo,
		Category:    meta.Category,
		Description: "Inventory of SUID/SGID binaries.",
		Evidence:    strings.Join(all, "\n"),
		References:  meta.Standards,
	}}
	if len(unexpected) > 0 {
		out = append(out, finding.Finding{
			ID: meta.ID + "-UNK", CheckID: meta.ID,
			Title:       fmt.Sprintf("%d unexpected SUID/SGID binary(ies)", len(unexpected)),
			Severity:    finding.SeverityMedium,
			Category:    meta.Category,
			Description: "These binaries are not on the baseline allowlist of common SUID/SGID files.",
			Risk:        "An attacker who can replace or symlink-attack a SUID binary may achieve root execution.",
			Evidence:    strings.Join(unexpected, "\n"),
			Remediation: finding.Remediation{
				Description: "Verify each entry is shipped by a trusted package and the SUID bit is required.",
				Steps: []string{
					"Confirm package: `dpkg -S <path>` / `rpm -qf <path>`",
					"If unneeded: `chmod u-s <path>` (or `chmod g-s` for SGID)",
				},
			},
			References: meta.Standards,
		})
	}
	return out, nil
}

func splitNonEmpty(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if l := strings.TrimSpace(line); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func basename(p string) string {
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

func init() {
	check.Register(worldWritableCheck{})
	check.Register(suidCheck{})
}

package system

import (
	"context"
	"strings"

	"github.com/hardner/hardner/internal/check"
	"github.com/hardner/hardner/internal/finding"
	"github.com/hardner/hardner/internal/runner"
	"github.com/hardner/hardner/internal/standards"
)

type macCheck struct{}

func (macCheck) Meta() check.Metadata {
	return check.Metadata{
		ID:          "SYS-003",
		Title:       "Mandatory Access Control (SELinux/AppArmor)",
		Category:    finding.CategorySystem,
		Description: "Verifies SELinux is enforcing or AppArmor is enabled.",
		Standards: []finding.Reference{
			standards.CIS("1.6", "Mandatory Access Control"),
			standards.NIST("AC-3", "Access Enforcement"),
		},
	}
}

func (c macCheck) Run(ctx context.Context, r runner.Runner) ([]finding.Finding, error) {
	meta := c.Meta()
	var ev strings.Builder
	state := "absent"

	if res, err := r.Run(ctx, "getenforce 2>/dev/null"); err == nil && res.ExitCode == 0 {
		out := strings.TrimSpace(res.Stdout)
		ev.WriteString("getenforce: " + out + "\n")
		switch strings.ToLower(out) {
		case "enforcing":
			state = "selinux-enforcing"
		case "permissive":
			state = "selinux-permissive"
		case "disabled":
			state = "selinux-disabled"
		}
	}
	if res, err := r.Run(ctx, "aa-status --enabled 2>/dev/null; echo aa_exit=$?"); err == nil {
		ev.WriteString("aa-status --enabled: " + strings.TrimSpace(res.Stdout) + "\n")
		if strings.Contains(res.Stdout, "aa_exit=0") {
			if state == "absent" {
				state = "apparmor-enabled"
			}
		}
	}

	switch state {
	case "selinux-enforcing", "apparmor-enabled":
		return []finding.Finding{{
			ID:          meta.ID + "-OK",
			CheckID:     meta.ID,
			Title:       "MAC enforced (" + state + ")",
			Severity:    finding.SeverityInfo,
			Category:    meta.Category,
			Evidence:    ev.String(),
			References:  meta.Standards,
		}}, nil
	case "selinux-permissive":
		return []finding.Finding{{
			ID:          meta.ID + "-PERM",
			CheckID:     meta.ID,
			Title:       "SELinux is permissive (logging only, not enforcing)",
			Severity:    finding.SeverityMedium,
			Category:    meta.Category,
			Description: "SELinux records denials but does not block them.",
			Risk:        "Confinement is advisory only; an attacker bypassing DAC will not be additionally constrained.",
			Evidence:    ev.String(),
			Remediation: finding.Remediation{
				Description: "Switch SELinux to enforcing mode after reviewing recent denials.",
				Steps:       []string{"Review denials: `ausearch -m avc --start recent`", "Set enforcing temporarily: `setenforce 1`", "Persist: edit /etc/selinux/config -> SELINUX=enforcing"},
				Bash:        "setenforce 1 && sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config",
			},
			References: meta.Standards,
		}}, nil
	default:
		return []finding.Finding{{
			ID:          meta.ID + "-OFF",
			CheckID:     meta.ID,
			Title:       "No mandatory access control is active",
			Severity:    finding.SeverityHigh,
			Category:    meta.Category,
			Description: "Neither SELinux (enforcing) nor AppArmor was detected.",
			Risk:        "Without MAC, the only access control between processes and files is traditional Unix DAC. A privilege escalation vulnerability has no extra barrier.",
			Evidence:    ev.String(),
			Remediation: finding.Remediation{
				Description: "Install and enable AppArmor (Debian/Ubuntu) or SELinux (RHEL family).",
				Steps: []string{
					"Debian/Ubuntu: `apt-get install -y apparmor apparmor-profiles && systemctl enable --now apparmor`",
					"RHEL family: ensure /etc/selinux/config has SELINUX=enforcing then reboot.",
				},
			},
			References: meta.Standards,
		}}, nil
	}
}

func init() { check.Register(macCheck{}) }

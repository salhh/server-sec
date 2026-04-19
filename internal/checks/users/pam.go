package users

import (
	"context"
	"strings"

	"github.com/hardner/hardner/internal/check"
	"github.com/hardner/hardner/internal/finding"
	"github.com/hardner/hardner/internal/runner"
	"github.com/hardner/hardner/internal/standards"
)

type pamCheck struct{}

func (pamCheck) Meta() check.Metadata {
	return check.Metadata{
		ID:          "USR-005",
		Title:       "PAM password policy",
		Category:    finding.CategoryUsers,
		Description: "Inspects pam_pwquality / pam_pwhistory configuration to confirm a minimum password strength policy is in place.",
		Standards: []finding.Reference{
			standards.CIS("5.4.1", "Configure password creation requirements"),
			standards.NIST("IA-5", "Authenticator Management"),
		},
	}
}

func (c pamCheck) Run(ctx context.Context, r runner.Runner) ([]finding.Finding, error) {
	meta := c.Meta()
	candidates := []string{
		"/etc/security/pwquality.conf",
		"/etc/pam.d/common-password",
		"/etc/pam.d/system-auth",
		"/etc/pam.d/password-auth",
	}
	var collected strings.Builder
	var any bool
	for _, p := range candidates {
		raw, err := r.ReadFile(ctx, p)
		if err != nil {
			continue
		}
		any = true
		collected.WriteString("# " + p + "\n")
		collected.Write(raw)
		collected.WriteString("\n")
	}
	if !any {
		return []finding.Finding{{
			ID:          meta.ID + "-MISSING",
			CheckID:     meta.ID,
			Title:       "No PAM password-policy files found",
			Severity:    finding.SeverityHigh,
			Category:    meta.Category,
			Description: "None of the standard PAM password-policy files were readable. Without pam_pwquality or pam_pwhistory, the system permits weak passwords.",
			Risk:        "Weak passwords are the most common cause of account takeover.",
			Remediation: finding.Remediation{
				Description: "Install libpam-pwquality / pam_pwquality and configure minimum password strength.",
				Steps: []string{
					"Debian/Ubuntu: `apt-get install -y libpam-pwquality`",
					"RHEL/CentOS: `dnf install -y libpwquality`",
					"Set minimum length & complexity in /etc/security/pwquality.conf (e.g. minlen=14, dcredit=-1, ucredit=-1, ocredit=-1, lcredit=-1).",
				},
				Bash:    "apt-get install -y libpam-pwquality && printf 'minlen=14\\ndcredit=-1\\nucredit=-1\\nocredit=-1\\nlcredit=-1\\n' >> /etc/security/pwquality.conf",
				Ansible: "- name: Install pam_pwquality\n  ansible.builtin.package:\n    name: libpam-pwquality\n    state: present",
			},
			References: meta.Standards,
		}}, nil
	}

	low := strings.ToLower(collected.String())
	hasMinlen := strings.Contains(low, "minlen")
	hasComplexity := strings.Contains(low, "dcredit") || strings.Contains(low, "ucredit") || strings.Contains(low, "ocredit") || strings.Contains(low, "lcredit")
	hasHistory := strings.Contains(low, "pam_pwhistory") || strings.Contains(low, "remember=")

	var weaknesses []string
	if !hasMinlen {
		weaknesses = append(weaknesses, "no minlen configured")
	}
	if !hasComplexity {
		weaknesses = append(weaknesses, "no character-class complexity configured (dcredit/ucredit/ocredit/lcredit)")
	}
	if !hasHistory {
		weaknesses = append(weaknesses, "no password history configured (pam_pwhistory remember=)")
	}

	if len(weaknesses) == 0 {
		return []finding.Finding{{
			ID:          meta.ID + "-OK",
			CheckID:     meta.ID,
			Title:       "PAM password policy present",
			Severity:    finding.SeverityInfo,
			Category:    meta.Category,
			Description: "pam_pwquality / pam_pwhistory directives detected in PAM configuration.",
			Evidence:    collected.String(),
			References:  meta.Standards,
		}}, nil
	}
	return []finding.Finding{{
		ID:          meta.ID + "-WEAK",
		CheckID:     meta.ID,
		Title:       "PAM password policy is incomplete",
		Severity:    finding.SeverityMedium,
		Category:    meta.Category,
		Description: "PAM password policy files exist but are missing one or more recommended directives: " + strings.Join(weaknesses, "; ") + ".",
		Risk:        "Without enforced length, complexity, and history, users may set easily guessable or recycled passwords.",
		Evidence:    collected.String(),
		Remediation: finding.Remediation{
			Description: "Add the missing directives to /etc/security/pwquality.conf and ensure pam_pwhistory is enabled in the password stack.",
			Steps: []string{
				"Set minlen=14 in /etc/security/pwquality.conf",
				"Set dcredit=-1 ucredit=-1 ocredit=-1 lcredit=-1",
				"Add `password requisite pam_pwhistory.so remember=5 use_authtok` to the password stack",
			},
			Bash:    "printf 'minlen=14\\ndcredit=-1\\nucredit=-1\\nocredit=-1\\nlcredit=-1\\n' >> /etc/security/pwquality.conf",
			Ansible: "- name: Enforce password quality\n  ansible.builtin.lineinfile:\n    path: /etc/security/pwquality.conf\n    line: \"{{ item }}\"\n    create: true\n  loop:\n    - minlen=14\n    - dcredit=-1\n    - ucredit=-1\n    - ocredit=-1\n    - lcredit=-1",
		},
		References: meta.Standards,
	}}, nil
}

func init() { check.Register(pamCheck{}) }

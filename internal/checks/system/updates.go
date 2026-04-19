package system

import (
	"context"
	"strings"

	"github.com/hardner/hardner/internal/check"
	"github.com/hardner/hardner/internal/finding"
	"github.com/hardner/hardner/internal/runner"
	"github.com/hardner/hardner/internal/standards"
)

type updatesCheck struct{}

func (updatesCheck) Meta() check.Metadata {
	return check.Metadata{
		ID:          "SYS-002",
		Title:       "Automatic security updates",
		Category:    finding.CategorySystem,
		Description: "Confirms unattended-upgrades (Debian/Ubuntu) or dnf-automatic (RHEL family) is enabled.",
		Standards: []finding.Reference{
			standards.CIS("1.9", "Ensure updates, patches, and additional security software are installed"),
			standards.NIST("SI-2", "Flaw Remediation"),
		},
	}
}

func (c updatesCheck) Run(ctx context.Context, r runner.Runner) ([]finding.Finding, error) {
	meta := c.Meta()
	var ev strings.Builder
	enabled := false

	// unattended-upgrades
	if raw, err := r.ReadFile(ctx, "/etc/apt/apt.conf.d/20auto-upgrades"); err == nil {
		ev.WriteString("# /etc/apt/apt.conf.d/20auto-upgrades\n")
		ev.Write(raw)
		ev.WriteString("\n")
		s := string(raw)
		if strings.Contains(s, `Update-Package-Lists "1"`) && strings.Contains(s, `Unattended-Upgrade "1"`) {
			enabled = true
		}
	}
	if res, err := r.Run(ctx, "systemctl is-enabled unattended-upgrades.service 2>/dev/null"); err == nil {
		if strings.TrimSpace(res.Stdout) == "enabled" {
			enabled = true
			ev.WriteString("unattended-upgrades.service: enabled\n")
		}
	}
	// dnf-automatic
	if res, err := r.Run(ctx, "systemctl is-enabled dnf-automatic.timer 2>/dev/null"); err == nil {
		if strings.TrimSpace(res.Stdout) == "enabled" {
			enabled = true
			ev.WriteString("dnf-automatic.timer: enabled\n")
		}
	}
	if enabled {
		return []finding.Finding{{
			ID:          meta.ID + "-OK",
			CheckID:     meta.ID,
			Title:       "Automatic security updates are enabled",
			Severity:    finding.SeverityInfo,
			Category:    meta.Category,
			Evidence:    ev.String(),
			References:  meta.Standards,
		}}, nil
	}
	return []finding.Finding{{
		ID:          meta.ID + "-OFF",
		CheckID:     meta.ID,
		Title:       "Automatic security updates are not enabled",
		Severity:    finding.SeverityHigh,
		Category:    meta.Category,
		Description: "Neither unattended-upgrades nor dnf-automatic appears to be enabled. Security patches will not be applied without manual intervention.",
		Risk:        "Unpatched systems are the most common entry point for opportunistic attackers. Public-facing services should be patched within 14-30 days of CVE disclosure.",
		Evidence:    ev.String(),
		Remediation: finding.Remediation{
			Description: "Enable an automatic security update mechanism appropriate for the distribution.",
			Steps: []string{
				"Debian/Ubuntu: `apt-get install -y unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades`",
				"RHEL/CentOS/Rocky: `dnf install -y dnf-automatic && systemctl enable --now dnf-automatic.timer`",
			},
			Bash:    "apt-get install -y unattended-upgrades && systemctl enable --now unattended-upgrades.service",
			Ansible: "- name: Enable unattended upgrades\n  ansible.builtin.package:\n    name: unattended-upgrades\n    state: present\n- name: Start unattended-upgrades\n  ansible.builtin.service:\n    name: unattended-upgrades\n    state: started\n    enabled: true",
		},
		References: meta.Standards,
	}}, nil
}

func init() { check.Register(updatesCheck{}) }

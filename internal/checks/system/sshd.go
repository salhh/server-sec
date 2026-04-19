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

type sshdCheck struct{}

func (sshdCheck) Meta() check.Metadata {
	return check.Metadata{
		ID:          "SYS-004",
		Title:       "OpenSSH server configuration",
		Category:    finding.CategorySystem,
		Description: "Validates the effective sshd configuration via `sshd -T` and flags weak settings.",
		Standards: []finding.Reference{
			standards.CIS("5.3", "Configure SSH Server"),
			standards.NIST("AC-17", "Remote Access"),
		},
	}
}

// parseSSHD parses `sshd -T` output ("key value\n" lines, lowercase keys).
func parseSSHD(out string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, " ", 2)
		if len(parts) != 2 {
			continue
		}
		m[strings.ToLower(parts[0])] = strings.TrimSpace(parts[1])
	}
	return m
}

type sshdRule struct {
	key      string
	bad      func(string) bool
	severity finding.Severity
	title    string
	risk     string
	fix      string
}

var sshdRules = []sshdRule{
	{
		key: "permitrootlogin", severity: finding.SeverityHigh,
		bad:   func(v string) bool { return strings.EqualFold(v, "yes") },
		title: "PermitRootLogin is enabled",
		risk:  "Direct root login over SSH means a single credential compromise yields full system control with no audit trail of which operator acted.",
		fix:   "PermitRootLogin no",
	},
	{
		key: "passwordauthentication", severity: finding.SeverityHigh,
		bad:   func(v string) bool { return strings.EqualFold(v, "yes") },
		title: "Password authentication is enabled on SSH",
		risk:  "Password auth is brute-forceable. Use public-key authentication exclusively.",
		fix:   "PasswordAuthentication no",
	},
	{
		key: "permitemptypasswords", severity: finding.SeverityCritical,
		bad:   func(v string) bool { return strings.EqualFold(v, "yes") },
		title: "Empty passwords are accepted by SSH",
		risk:  "Any account with no password becomes a trivial entry point.",
		fix:   "PermitEmptyPasswords no",
	},
	{
		key: "x11forwarding", severity: finding.SeverityLow,
		bad:   func(v string) bool { return strings.EqualFold(v, "yes") },
		title: "X11Forwarding is enabled",
		risk:  "Increases attack surface for compromised X clients on the server.",
		fix:   "X11Forwarding no",
	},
	{
		key: "protocol", severity: finding.SeverityHigh,
		bad:   func(v string) bool { return strings.Contains(v, "1") },
		title: "SSH protocol 1 is enabled",
		risk:  "SSHv1 has known cryptographic flaws and must not be used.",
		fix:   "Protocol 2",
	},
	{
		key: "logingracetime", severity: finding.SeverityLow,
		bad:   func(v string) bool { return v == "0" || v == "120" },
		title: "LoginGraceTime is too permissive",
		risk:  "A long grace period allows more concurrent unauthenticated connections, easing DoS.",
		fix:   "LoginGraceTime 60",
	},
	{
		key: "maxauthtries", severity: finding.SeverityLow,
		bad: func(v string) bool {
			return v != "" && v != "1" && v != "2" && v != "3" && v != "4"
		},
		title: "MaxAuthTries is too high",
		risk:  "Allowing many auth tries per connection eases brute-forcing.",
		fix:   "MaxAuthTries 4",
	},
}

func (c sshdCheck) Run(ctx context.Context, r runner.Runner) ([]finding.Finding, error) {
	meta := c.Meta()
	res, err := r.Run(ctx, "sshd -T 2>/dev/null")
	if err != nil || res.ExitCode != 0 || strings.TrimSpace(res.Stdout) == "" {
		// Fallback to /etc/ssh/sshd_config (less authoritative, but better than nothing).
		raw, ferr := r.ReadFile(ctx, "/etc/ssh/sshd_config")
		if ferr != nil {
			return []finding.Finding{{
				ID: meta.ID + "-MISSING", CheckID: meta.ID,
				Title:       "Could not read sshd configuration",
				Severity:    finding.SeverityInfo,
				Category:    meta.Category,
				Description: "Neither `sshd -T` nor /etc/ssh/sshd_config returned data; the host may not run sshd.",
				References:  meta.Standards,
			}}, nil
		}
		res.Stdout = string(raw)
	}
	cfg := parseSSHD(res.Stdout)

	var out []finding.Finding
	out = append(out, finding.Finding{
		ID: meta.ID + "-DUMP", CheckID: meta.ID,
		Title:       "sshd effective configuration",
		Severity:    finding.SeverityInfo,
		Category:    meta.Category,
		Description: "Snapshot of sshd configuration as seen by the server.",
		Evidence:    res.Stdout,
		References:  meta.Standards,
	})
	for _, rule := range sshdRules {
		v, ok := cfg[rule.key]
		if !ok {
			continue
		}
		if !rule.bad(v) {
			continue
		}
		out = append(out, finding.Finding{
			ID:          fmt.Sprintf("%s-%s", meta.ID, strings.ToUpper(rule.key)),
			CheckID:     meta.ID,
			Title:       rule.title,
			Severity:    rule.severity,
			Category:    meta.Category,
			Description: fmt.Sprintf("sshd reports %s = %s", rule.key, v),
			Risk:        rule.risk,
			Evidence:    rule.key + " " + v,
			Remediation: finding.Remediation{
				Description: "Set the recommended value in /etc/ssh/sshd_config and reload sshd.",
				Steps: []string{
					"Edit /etc/ssh/sshd_config: `" + rule.fix + "`",
					"Validate: `sshd -t`",
					"Reload: `systemctl reload sshd`",
				},
				Bash:    fmt.Sprintf("sed -i '/^%s/d' /etc/ssh/sshd_config && echo '%s' >> /etc/ssh/sshd_config && sshd -t && systemctl reload sshd", capitaliseKey(rule.key), rule.fix),
				Ansible: "- name: Harden sshd\n  ansible.builtin.lineinfile:\n    path: /etc/ssh/sshd_config\n    regexp: '^" + capitaliseKey(rule.key) + "'\n    line: '" + rule.fix + "'\n  notify: reload sshd",
			},
			References: meta.Standards,
		})
	}
	return out, nil
}

func capitaliseKey(k string) string {
	switch k {
	case "permitrootlogin":
		return "PermitRootLogin"
	case "passwordauthentication":
		return "PasswordAuthentication"
	case "permitemptypasswords":
		return "PermitEmptyPasswords"
	case "x11forwarding":
		return "X11Forwarding"
	case "protocol":
		return "Protocol"
	case "logingracetime":
		return "LoginGraceTime"
	case "maxauthtries":
		return "MaxAuthTries"
	}
	return k
}

func init() { check.Register(sshdCheck{}) }

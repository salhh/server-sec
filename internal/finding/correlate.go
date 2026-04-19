package finding

import (
	"strings"
)

// Correlate scans the supplied findings, emits new "correlation" findings
// when high-risk combinations are present, and may bump the severity of the
// underlying findings. The returned slice is the original list plus any
// correlations appended.
func Correlate(in []Finding) []Finding {
	idx := indexByID(in)
	out := append([]Finding{}, in...)

	// Rule 1: SSH PermitRootLogin=yes + SSH port publicly exposed -> Critical.
	if rootLogin, ok := idx["SYS-004-PERMITROOTLOGIN"]; ok {
		if portsExposed, ok := idx["NET-001-PUBLIC"]; ok && containsPort(portsExposed.Evidence, ":22") {
			bumpSeverity(out, rootLogin.ID, SeverityCritical)
			out = append(out, Finding{
				ID:           "COR-001",
				CheckID:      "COR-001",
				Title:        "SSH allows root login AND is publicly exposed",
				Severity:     SeverityCritical,
				Category:     CategoryCorrelation,
				Description:  "PermitRootLogin=yes combined with a publicly bound SSH port creates an internet-reachable single-credential path to full system compromise.",
				Risk:         "An attacker only needs the root password (or a single key compromise) to take over the host. Brute force tools target this configuration first.",
				Correlations: []string{rootLogin.ID, portsExposed.ID},
				Remediation: Remediation{
					Description: "Disable root login over SSH AND restrict the SSH port to trusted networks.",
					Steps: []string{
						"Set `PermitRootLogin no` in /etc/ssh/sshd_config and reload sshd",
						"Restrict SSH at the firewall: `ufw allow from <admin-cidr> to any port 22`",
					},
				},
			})
		}
	}

	// Rule 2: PasswordAuthentication=yes + lots of failed logins -> High correlation.
	if passAuth, ok := idx["SYS-004-PASSWORDAUTHENTICATION"]; ok {
		if fails, ok := idx["USR-004-FAIL"]; ok {
			out = append(out, Finding{
				ID:           "COR-002",
				CheckID:      "COR-002",
				Title:        "SSH password authentication is enabled while brute-force traffic is observed",
				Severity:     SeverityHigh,
				Category:     CategoryCorrelation,
				Description:  "PasswordAuthentication=yes is exploitable; recent auth.log shows failed login attempts that match brute-force patterns.",
				Risk:         "Continued exposure raises the probability of a successful guess against weak passwords.",
				Correlations: []string{passAuth.ID, fails.ID},
				Remediation: Remediation{
					Description: "Disable password authentication and rely solely on public-key authentication; enable fail2ban.",
				},
			})
		}
	}

	// Rule 3: No firewall + any publicly exposed service -> bump firewall finding.
	if noFw, ok := idx["NET-002-NONE"]; ok {
		if pub, ok := idx["NET-001-PUBLIC"]; ok {
			out = append(out, Finding{
				ID:           "COR-003",
				CheckID:      "COR-003",
				Title:        "Publicly exposed services with no host firewall",
				Severity:     SeverityCritical,
				Category:     CategoryCorrelation,
				Description:  "One or more services bind to public interfaces while no host firewall enforces ingress restrictions.",
				Risk:         "Every listening port is reachable from anywhere; a single zero-day in any service results in compromise.",
				Correlations: []string{noFw.ID, pub.ID},
				Remediation: Remediation{
					Description: "Enable a host firewall with default-deny ingress; allow only the ports actually required.",
				},
			})
		}
	}

	// Rule 4: SELinux/AppArmor off + multiple SUID anomalies -> bump MAC finding.
	if macOff, ok := idx["SYS-003-OFF"]; ok {
		if _, ok := idx["SYS-006-UNK"]; ok {
			bumpSeverity(out, macOff.ID, SeverityCritical)
		}
	}
	return out
}

func indexByID(fs []Finding) map[string]Finding {
	out := map[string]Finding{}
	for _, f := range fs {
		out[f.ID] = f
	}
	return out
}

func bumpSeverity(fs []Finding, id string, to Severity) {
	for i := range fs {
		if fs[i].ID == id && fs[i].Severity.Rank() < to.Rank() {
			fs[i].Severity = to
		}
	}
}

func containsPort(ev, port string) bool {
	return strings.Contains(ev, port+" ") || strings.Contains(ev, port+"\n") || strings.HasSuffix(strings.TrimSpace(ev), port)
}

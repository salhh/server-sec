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

type sshKeysCheck struct{}

func (sshKeysCheck) Meta() check.Metadata {
	return check.Metadata{
		ID:          "USR-006",
		Title:       "SSH authorized_keys inventory",
		Category:    finding.CategoryUsers,
		Description: "Enumerates ~/.ssh/authorized_keys for every user with a home directory and surfaces weak key types or excessive entries.",
		Standards: []finding.Reference{
			standards.CIS("5.3.10", "Ensure SSH PermitUserEnvironment is disabled"),
			standards.NIST("AC-2", "Account Management"),
		},
	}
}

func (c sshKeysCheck) Run(ctx context.Context, r runner.Runner) ([]finding.Finding, error) {
	entries, _, err := readPasswd(ctx, r)
	if err != nil {
		return nil, err
	}
	meta := c.Meta()

	type userKeys struct {
		User string
		Keys []string
		Weak []string
	}
	var inv []userKeys
	for _, e := range entries {
		if e.Home == "" || e.Home == "/" {
			continue
		}
		path := strings.TrimRight(e.Home, "/") + "/.ssh/authorized_keys"
		raw, rerr := r.ReadFile(ctx, path)
		if rerr != nil {
			continue
		}
		uk := userKeys{User: e.Name}
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			uk.Keys = append(uk.Keys, summarizeKey(line))
			if isWeakKey(line) {
				uk.Weak = append(uk.Weak, summarizeKey(line))
			}
		}
		if len(uk.Keys) > 0 {
			inv = append(inv, uk)
		}
	}
	if len(inv) == 0 {
		return []finding.Finding{{
			ID:          meta.ID + "-NONE",
			CheckID:     meta.ID,
			Title:       "No authorized_keys files found",
			Severity:    finding.SeverityInfo,
			Category:    meta.Category,
			Description: "No accounts have an ~/.ssh/authorized_keys file the audit could read.",
			References:  meta.Standards,
		}}, nil
	}
	sort.Slice(inv, func(i, j int) bool { return inv[i].User < inv[j].User })

	var ev strings.Builder
	var weakUsers []string
	totalKeys := 0
	for _, uk := range inv {
		fmt.Fprintf(&ev, "%s: %d key(s)\n", uk.User, len(uk.Keys))
		for _, k := range uk.Keys {
			fmt.Fprintf(&ev, "  - %s\n", k)
		}
		totalKeys += len(uk.Keys)
		if len(uk.Weak) > 0 {
			weakUsers = append(weakUsers, uk.User)
		}
	}

	out := []finding.Finding{{
		ID:          meta.ID + "-INV",
		CheckID:     meta.ID,
		Title:       fmt.Sprintf("%d SSH key(s) authorised across %d account(s)", totalKeys, len(inv)),
		Severity:    finding.SeverityInfo,
		Category:    meta.Category,
		Description: "Inventory of authorized_keys entries by user. Review whether each key still corresponds to a current operator.",
		Evidence:    ev.String(),
		References:  meta.Standards,
	}}
	if len(weakUsers) > 0 {
		out = append(out, finding.Finding{
			ID:          meta.ID + "-WEAK",
			CheckID:     meta.ID,
			Title:       fmt.Sprintf("Weak SSH key types authorised for %s", strings.Join(weakUsers, ", ")),
			Severity:    finding.SeverityHigh,
			Category:    meta.Category,
			Description: "ssh-dss (DSA) or RSA keys shorter than 2048 bits are considered cryptographically weak.",
			Risk:        "An attacker may be able to brute-force or otherwise compromise weak SSH keys, gaining authenticated access.",
			Remediation: finding.Remediation{
				Description: "Replace weak keys with ed25519 or RSA >= 3072 bits and remove the deprecated entries.",
				Steps: []string{
					"Generate a new key on the operator's workstation: `ssh-keygen -t ed25519`",
					"Append the new public key to ~/.ssh/authorized_keys",
					"Remove the weak entry from ~/.ssh/authorized_keys",
				},
			},
			References: meta.Standards,
		})
	}
	return out, nil
}

// summarizeKey returns "<type> <comment>" so the report does not echo the
// full base64 key material (which is not secret but is noisy).
func summarizeKey(line string) string {
	parts := strings.Fields(line)
	if len(parts) < 2 {
		return line
	}
	keyType := parts[0]
	comment := ""
	if len(parts) >= 3 {
		comment = strings.Join(parts[2:], " ")
	}
	keyMaterialLen := len(parts[1])
	return fmt.Sprintf("%s (%d-byte b64 material) %s", keyType, keyMaterialLen, comment)
}

func isWeakKey(line string) bool {
	parts := strings.Fields(line)
	if len(parts) < 2 {
		return false
	}
	switch parts[0] {
	case "ssh-dss":
		return true
	case "ssh-rsa":
		// Heuristic: < ~370 b64 chars usually means < 2048-bit RSA.
		if len(parts[1]) < 370 {
			return true
		}
	}
	return false
}

func init() { check.Register(sshKeysCheck{}) }

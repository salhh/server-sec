// Package finding contains the data model emitted by every check.
package finding

import "strings"

// Severity ranks a finding's risk.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Rank returns a numeric ranking suitable for comparison/sort (higher = worse).
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	case SeverityInfo:
		return 0
	}
	return -1
}

// ParseSeverity parses a string into a Severity, defaulting to Info on unknown.
func ParseSeverity(s string) Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return SeverityCritical
	case "high":
		return SeverityHigh
	case "medium", "med":
		return SeverityMedium
	case "low":
		return SeverityLow
	case "info", "informational":
		return SeverityInfo
	}
	return SeverityInfo
}

// Category groups findings by audit area for reporting.
type Category string

const (
	CategoryUsers       Category = "users"
	CategoryProcesses   Category = "processes"
	CategoryNetwork     Category = "network"
	CategorySystem      Category = "system"
	CategoryPersistence Category = "persistence"
	CategoryLogs        Category = "logs"
	CategoryCorrelation Category = "correlation"
)

// Reference points at an external standard or benchmark.
type Reference struct {
	Standard string `json:"standard"` // "CIS", "NIST", "STIG"
	ID       string `json:"id"`       // "5.2.7", "AC-2"
	Title    string `json:"title,omitempty"`
	URL      string `json:"url,omitempty"`
}

// Remediation describes how to fix a finding.
type Remediation struct {
	Description string   `json:"description"`
	Steps       []string `json:"steps,omitempty"`
	Bash        string   `json:"bash,omitempty"`
	Ansible     string   `json:"ansible,omitempty"`
}

// Finding is the canonical record produced by a Check.
type Finding struct {
	ID          string      `json:"id"`
	CheckID     string      `json:"check_id"`
	Title       string      `json:"title"`
	Severity    Severity    `json:"severity"`
	Category    Category    `json:"category"`
	Description string      `json:"description"`
	Risk        string      `json:"risk,omitempty"`
	Evidence    string      `json:"evidence,omitempty"`
	Remediation Remediation `json:"remediation"`
	References  []Reference `json:"references,omitempty"`
	// Correlations holds IDs of findings linked by the correlator. Populated
	// after collection; empty for raw check output.
	Correlations []string `json:"correlations,omitempty"`
}

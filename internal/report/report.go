// Package report assembles and renders the final scan output.
package report

import (
	"sort"
	"time"

	"github.com/hardner/hardner/internal/finding"
)

// Meta describes the run.
type Meta struct {
	Hostname    string    `json:"hostname"`
	Target      string    `json:"target"`
	OS          string    `json:"os,omitempty"`
	Kernel      string    `json:"kernel,omitempty"`
	ToolVersion string    `json:"tool_version"`
	StartedAt   time.Time `json:"started_at"`
	FinishedAt  time.Time `json:"finished_at"`
	DurationMS  int64     `json:"duration_ms"`
}

// Summary is a count rollup used at the top of the report.
type Summary struct {
	Total            int            `json:"total"`
	CountsBySeverity map[string]int `json:"counts_by_severity"`
	CountsByCategory map[string]int `json:"counts_by_category"`
	TopFindings      []finding.Finding `json:"top_findings,omitempty"`
}

// CheckRun captures per-check timing and any error for the appendix.
type CheckRun struct {
	CheckID   string `json:"check_id"`
	Title     string `json:"title"`
	Category  string `json:"category"`
	DurationMS int64 `json:"duration_ms"`
	Error     string `json:"error,omitempty"`
	Findings  int   `json:"findings"`
}

// Report is the top-level structure marshalled to JSON and rendered to MD.
type Report struct {
	Meta         Meta              `json:"meta"`
	Summary      Summary           `json:"summary"`
	Findings     []finding.Finding `json:"findings"`
	Correlations []finding.Finding `json:"correlations"`
	CheckRuns    []CheckRun        `json:"check_runs"`
	AuditLogPath string            `json:"audit_log_path,omitempty"`
}

// Build assembles a Report from raw findings + run metadata.
func Build(meta Meta, all []finding.Finding, runs []CheckRun, auditLogPath string) Report {
	// Split into findings vs correlations.
	var findings, correlations []finding.Finding
	for _, f := range all {
		if f.Category == finding.CategoryCorrelation {
			correlations = append(correlations, f)
		} else {
			findings = append(findings, f)
		}
	}
	// Sort findings by severity desc, then by ID for deterministic output.
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Severity.Rank() != findings[j].Severity.Rank() {
			return findings[i].Severity.Rank() > findings[j].Severity.Rank()
		}
		return findings[i].ID < findings[j].ID
	})

	bySev := map[string]int{}
	byCat := map[string]int{}
	for _, f := range append(findings, correlations...) {
		bySev[string(f.Severity)]++
		byCat[string(f.Category)]++
	}

	top := topN(findings, 10)
	return Report{
		Meta:         meta,
		Summary:      Summary{Total: len(findings) + len(correlations), CountsBySeverity: bySev, CountsByCategory: byCat, TopFindings: top},
		Findings:     findings,
		Correlations: correlations,
		CheckRuns:    runs,
		AuditLogPath: auditLogPath,
	}
}

func topN(fs []finding.Finding, n int) []finding.Finding {
	sorted := append([]finding.Finding{}, fs...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].Severity.Rank() > sorted[j].Severity.Rank()
	})
	out := make([]finding.Finding, 0, n)
	for _, f := range sorted {
		if f.Severity == finding.SeverityInfo {
			break
		}
		out = append(out, f)
		if len(out) >= n {
			break
		}
	}
	return out
}

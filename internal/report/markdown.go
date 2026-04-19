package report

import (
	_ "embed"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"text/template"
	"time"

	"github.com/hardner/hardner/internal/finding"
	"github.com/hardner/hardner/internal/sanitize"
)

//go:embed templates/report.md.tmpl
var markdownTemplate string

// WriteMarkdown renders the report as Markdown to path. Evidence and freeform
// strings are sanitized before rendering.
func WriteMarkdown(path string, r Report) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	defer f.Close()
	return EncodeMarkdown(f, r)
}

// EncodeMarkdown renders the report as Markdown to w.
func EncodeMarkdown(w io.Writer, r Report) error {
	r = sanitizeReport(r)
	tmpl, err := template.New("report").Funcs(funcMap()).Parse(markdownTemplate)
	if err != nil {
		return fmt.Errorf("parse template: %w", err)
	}
	return tmpl.Execute(w, r)
}

func funcMap() template.FuncMap {
	return template.FuncMap{
		"upper":   strings.ToUpper,
		"title":   func(s string) string { return strings.Title(s) }, //nolint:staticcheck
		"string":  func(s finding.Severity) string { return string(s) },
		"join":    strings.Join,
		"inc":     func(i int) int { return i + 1 },
		"fmtTime": func(t time.Time) string { return t.UTC().Format(time.RFC3339) },
		"refs": func(rs []finding.Reference) string {
			parts := make([]string, len(rs))
			for i, r := range rs {
				parts[i] = fmt.Sprintf("%s %s — %s", r.Standard, r.ID, r.Title)
			}
			return strings.Join(parts, "; ")
		},
		"groupByCategory": func(fs []finding.Finding) map[string][]finding.Finding {
			out := map[string][]finding.Finding{}
			for _, f := range fs {
				out[string(f.Category)] = append(out[string(f.Category)], f)
			}
			for k := range out {
				sort.SliceStable(out[k], func(i, j int) bool {
					if out[k][i].Severity.Rank() != out[k][j].Severity.Rank() {
						return out[k][i].Severity.Rank() > out[k][j].Severity.Rank()
					}
					return out[k][i].ID < out[k][j].ID
				})
			}
			return out
		},
	}
}

func sanitizeReport(r Report) Report {
	for i := range r.Findings {
		r.Findings[i] = sanitizeFinding(r.Findings[i])
	}
	for i := range r.Correlations {
		r.Correlations[i] = sanitizeFinding(r.Correlations[i])
	}
	for i := range r.Summary.TopFindings {
		r.Summary.TopFindings[i] = sanitizeFinding(r.Summary.TopFindings[i])
	}
	return r
}

func sanitizeFinding(f finding.Finding) finding.Finding {
	f.Evidence = sanitize.Redact(f.Evidence)
	f.Description = sanitize.Redact(f.Description)
	f.Risk = sanitize.Redact(f.Risk)
	f.Remediation.Description = sanitize.Redact(f.Remediation.Description)
	f.Remediation.Bash = sanitize.Redact(f.Remediation.Bash)
	f.Remediation.Ansible = sanitize.Redact(f.Remediation.Ansible)
	for i := range f.Remediation.Steps {
		f.Remediation.Steps[i] = sanitize.Redact(f.Remediation.Steps[i])
	}
	return f
}

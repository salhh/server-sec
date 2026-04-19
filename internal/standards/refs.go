// Package standards holds canonical reference data used to map findings to
// recognised benchmarks (CIS) and frameworks (NIST 800-53).
//
// Adding a new benchmark = data-only change here.
package standards

import "github.com/hardner/hardner/internal/finding"

// CIS returns a CIS benchmark reference.
func CIS(id, title string) finding.Reference {
	return finding.Reference{Standard: "CIS", ID: id, Title: title, URL: "https://www.cisecurity.org/cis-benchmarks/"}
}

// NIST returns a NIST 800-53 control reference.
func NIST(id, title string) finding.Reference {
	return finding.Reference{Standard: "NIST 800-53", ID: id, Title: title, URL: "https://csrc.nist.gov/projects/risk-management/sp800-53-controls"}
}

// STIG returns a DISA STIG reference (placeholder, unused in v1).
func STIG(id, title string) finding.Reference {
	return finding.Reference{Standard: "DISA STIG", ID: id, Title: title}
}

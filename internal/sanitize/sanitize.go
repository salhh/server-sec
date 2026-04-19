// Package sanitize redacts secrets from text before it is written into a
// report. The intent is best-effort defence-in-depth: an analyst should still
// review reports, but accidental disclosure of obvious credentials in evidence
// strings is prevented.
package sanitize

import (
	"regexp"
	"strings"
)

// redactionMarker is what replacement text inserted by Redact looks like.
const redactionMarker = "[REDACTED]"

var (
	// PEM blocks: matches the smallest non-greedy region between BEGIN and END.
	pemBlock = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----`)

	// key=value style secrets in config files, env dumps, command lines, etc.
	// Captures the key + delimiter so the marker replaces only the value.
	kvSecret = regexp.MustCompile(`(?i)\b(password|passwd|pass|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|bearer)\b\s*[:=]\s*("[^"]*"|'[^']*'|\S+)`)

	// AWS access key id pattern.
	awsAccessKey = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)

	// Bearer / authorization tokens in HTTP headers / curl.
	bearer = regexp.MustCompile(`(?i)(authorization\s*[:=]\s*bearer\s+)([A-Za-z0-9._\-]+)`)

	// Generic JWT (eyJ... three base64url segments separated by dots).
	jwt = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)

	// Long hex strings that look like API tokens or hashes (>=32 hex chars).
	longHex = regexp.MustCompile(`\b[0-9a-fA-F]{32,}\b`)
)

// Redact returns s with known secret patterns replaced by [REDACTED]. Safe to
// call on already-sanitised strings (idempotent).
func Redact(s string) string {
	if s == "" {
		return s
	}
	s = pemBlock.ReplaceAllString(s, "-----BEGIN PRIVATE KEY-----\n"+redactionMarker+"\n-----END PRIVATE KEY-----")
	s = kvSecret.ReplaceAllStringFunc(s, func(match string) string {
		// Preserve the key + delimiter, redact the value.
		idx := strings.IndexAny(match, "=:")
		if idx < 0 {
			return redactionMarker
		}
		return match[:idx+1] + redactionMarker
	})
	s = awsAccessKey.ReplaceAllString(s, redactionMarker)
	s = bearer.ReplaceAllString(s, "${1}"+redactionMarker)
	s = jwt.ReplaceAllString(s, redactionMarker)
	s = longHex.ReplaceAllString(s, redactionMarker)
	return s
}

// Lines applies Redact line by line which is occasionally useful when the
// caller wants to preserve formatting precisely.
func Lines(s string) string {
	parts := strings.Split(s, "\n")
	for i, p := range parts {
		parts[i] = Redact(p)
	}
	return strings.Join(parts, "\n")
}

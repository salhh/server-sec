package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
)

// WriteJSON marshals r as indented JSON to path.
func WriteJSON(path string, r Report) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	defer f.Close()
	return EncodeJSON(f, r)
}

// EncodeJSON writes r as indented JSON to w. Evidence and freeform strings
// are passed through the secret sanitizer first.
func EncodeJSON(w io.Writer, r Report) error {
	r = sanitizeReport(r)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}

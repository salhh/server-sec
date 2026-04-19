package sanitize

import (
	"strings"
	"testing"
)

func TestRedact_PEMBlock(t *testing.T) {
	in := "before\n-----BEGIN RSA PRIVATE KEY-----\nABC123\nDEF456\n-----END RSA PRIVATE KEY-----\nafter"
	out := Redact(in)
	if strings.Contains(out, "ABC123") || strings.Contains(out, "DEF456") {
		t.Fatalf("PEM body not redacted: %q", out)
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("missing marker: %q", out)
	}
}

func TestRedact_KeyValue(t *testing.T) {
	cases := []string{
		`password=hunter2`,
		`PASSWORD: "hunter2"`,
		`api_key = abc123def456`,
		`token: ghp_abcdef1234567890`,
		`client_secret='shh'`,
	}
	for _, in := range cases {
		out := Redact(in)
		if strings.Contains(out, "hunter2") || strings.Contains(out, "abc123def456") || strings.Contains(out, "ghp_abcdef") || strings.Contains(out, "shh") {
			t.Errorf("not redacted: %q -> %q", in, out)
		}
	}
}

func TestRedact_AWSKey(t *testing.T) {
	in := "key: AKIAIOSFODNN7EXAMPLE other"
	out := Redact(in)
	if strings.Contains(out, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("aws key leaked: %q", out)
	}
}

func TestRedact_Bearer(t *testing.T) {
	in := "Authorization: Bearer abc.def.ghi-jkl"
	out := Redact(in)
	if strings.Contains(out, "abc.def.ghi-jkl") {
		t.Fatalf("bearer leaked: %q", out)
	}
}

func TestRedact_JWT(t *testing.T) {
	in := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturePartHere"
	out := Redact(in)
	if strings.Contains(out, "eyJhbGciOiJIUzI1NiJ9") {
		t.Fatalf("jwt leaked: %q", out)
	}
}

func TestRedact_Idempotent(t *testing.T) {
	in := "password=hunter2"
	once := Redact(in)
	twice := Redact(once)
	if once != twice {
		t.Fatalf("not idempotent: %q vs %q", once, twice)
	}
}

func TestRedact_PreservesUnrelated(t *testing.T) {
	in := "uid=0(root) gid=0(root) groups=0(root)"
	out := Redact(in)
	if !strings.Contains(out, "uid=0") || !strings.Contains(out, "root") {
		t.Fatalf("over-redacted: %q", out)
	}
}

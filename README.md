# hardner

A read-only Linux server security assessment & hardening audit tool.

`hardner` audits a target host (locally or over SSH), maps each finding to
recognised standards (CIS Benchmarks, NIST 800-53), correlates cross-cutting
risks, and emits both machine-readable JSON and a human-readable Markdown
report. Every command the tool runs is recorded to a JSONL audit log so that
operators can prove exactly what was touched.

## Highlights

- **Read-only by default.** No system state is modified. The reserved
  `--allow-write` flag is not implemented in v1 and rejected at startup.
- **Single static binary** (Go); no agent, no runtime dependencies on the
  target beyond the standard core utils (`ps`, `ss`/`netstat`, `find`, `cat`,
  `systemctl`).
- **Two execution modes:** `--target local` runs in-process; `--target
  ssh://user@host:22` dials the host with `golang.org/x/crypto/ssh`.
- **CIS / NIST mapping** on every applicable finding.
- **Cross-check correlation** (e.g., `PermitRootLogin=yes` + public SSH port
  → `COR-001` Critical).
- **Sanitisation layer** strips PEM blocks, `password=`/`token=`/`secret=`
  values, AWS-style access keys, JWTs, and bearer tokens from any evidence
  string before it reaches the report.
- **Modular check architecture** — each audit check is a single `Check`
  implementation registered in `init()`. Adding a new check is one file.

## Install

You need Go 1.21+ to build:

```bash
git clone https://github.com/hardner/hardner
cd hardner
make build           # → bin/hardner
```

Or cross-compile a static Linux binary from any host:

```bash
make cross           # produces bin/hardner-linux-amd64 etc.
```

## Usage

### Scan the local host

```bash
sudo ./bin/hardner scan \
    --output report.json \
    --markdown report.md \
    --audit-log hardner-audit.jsonl
```

### Scan a remote host over SSH

```bash
./bin/hardner scan \
    --target ssh://ops@web-edge-01.example.com:22 \
    --ssh-key ~/.ssh/id_ed25519 \
    --known-hosts ~/.ssh/known_hosts \
    --output reports/web-edge-01.json \
    --markdown reports/web-edge-01.md
```

Password auth (read from stdin):

```bash
printf '%s' "$SSH_PASSWORD" | ./bin/hardner scan \
    --target ssh://ops@host \
    --ssh-password-stdin
```

### Filter the run

```bash
# Only network + system checks:
hardner scan --only network,system

# Skip log analysis:
hardner scan --skip logs

# Only show findings >= medium in the report:
hardner scan --severity-threshold medium
```

### List available checks

```bash
hardner checks
```

## Flags reference

| Flag | Default | Description |
|---|---|---|
| `--target` | `local` | `local` or `ssh://user@host[:port]` |
| `--ssh-key` | _(none)_ | Path to SSH private key |
| `--ssh-password-stdin` | `false` | Read SSH password from stdin |
| `--known-hosts` | _(none)_ | Path to known_hosts (omit for TOFU) |
| `--output` | `report.json` | JSON report path |
| `--markdown` | `report.md` | Markdown report path |
| `--audit-log` | `hardner-audit.jsonl` | JSONL audit log path |
| `--only` | _(all)_ | Category allowlist |
| `--skip` | _(none)_ | Category skiplist |
| `--severity-threshold` | _(none)_ | Drop findings below this severity |
| `--timeout` | `5m` | Overall scan deadline |

## Categories

`users`, `processes`, `network`, `system`, `persistence`, `logs`,
`correlation`.

## Architecture

```
cmd/hardner                  CLI (cobra)
internal/runner              Local + SSH command runners (audit-logged)
internal/audit               JSONL audit logger
internal/check               Check interface + global registry
internal/checks/<category>   Individual check modules (init() registered)
internal/finding             Finding model + cross-check correlator
internal/sanitize            Secret redaction
internal/report              JSON + Markdown report writers
internal/standards           CIS / NIST reference helpers
```

A `Runner` is the only abstraction every check sees, so adding a new
execution backend (Docker, Kubernetes, AWS SSM Run Command) means
implementing one interface; every existing check then runs unchanged.

## Adding a new check

1. Create a file under `internal/checks/<category>/<id>.go`:

   ```go
   package mycategory

   import (
       "context"
       "github.com/hardner/hardner/internal/check"
       "github.com/hardner/hardner/internal/finding"
       "github.com/hardner/hardner/internal/runner"
       "github.com/hardner/hardner/internal/standards"
   )

   type myCheck struct{}

   func (myCheck) Meta() check.Metadata {
       return check.Metadata{
           ID:       "MYC-001",
           Title:    "Brief title",
           Category: finding.CategorySystem,
           Standards: []finding.Reference{
               standards.CIS("1.2.3", "Some control"),
           },
       }
   }

   func (c myCheck) Run(ctx context.Context, r runner.Runner) ([]finding.Finding, error) {
       res, err := r.Run(ctx, "some --command")
       if err != nil { return nil, err }
       // …analyse res, build findings…
       return nil, nil
   }

   func init() { check.Register(myCheck{}) }
   ```

2. If you created a brand-new package, side-effect-import it from
   `internal/checks/allchecks/allchecks.go`:

   ```go
   _ "github.com/hardner/hardner/internal/checks/mycategory"
   ```

3. Run `go test ./...` and `go vet ./...`. Build and verify with
   `hardner checks` that your new ID appears.

## Audit log

Every `Run`/`ReadFile`/`Stat` call performed by the tool is appended to the
audit log as a JSON line:

```json
{"timestamp":"2026-04-19T10:14:03.812Z","target":"ssh://ops@web-edge-01:22","action":"exec","command":"ss -tulnp 2>/dev/null","exit_code":0,"duration_ms":42}
```

Keep this file with the report when archiving — it is the proof that the
audit was strictly read-only.

## Security & operational notes

- The tool reads sensitive files (`/etc/shadow` is **not** read; `/etc/passwd`
  and PAM configs are). Run as root only when you need privileged log access.
- The Markdown and JSON reports include effective sshd configuration, ps
  output, and listener tables. Treat them as confidential.
- Best-effort secret redaction is applied, but you should still review
  reports before sharing them outside the operations team.
- For SSH targets, prefer `--known-hosts` over the default trust-on-first-use
  fallback.

## Roadmap (not in v1)

- Baseline / drift detection between scans
- CVE lookup against installed package versions
- Scoring system (security posture index)
- SIEM integrations (Splunk HEC, Elastic, OpenSearch)
- Cloud and container plugins (AWS / k8s / Docker) — the `Runner` interface
  is the seam they will plug into.

## Sample output

See [`examples/sample-report.json`](examples/sample-report.json) and
[`examples/sample-report.md`](examples/sample-report.md).

## License

Apache-2.0.

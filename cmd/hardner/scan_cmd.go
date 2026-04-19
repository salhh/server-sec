package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/hardner/hardner/internal/audit"
	"github.com/hardner/hardner/internal/check"
	_ "github.com/hardner/hardner/internal/checks/allchecks"
	"github.com/hardner/hardner/internal/finding"
	"github.com/hardner/hardner/internal/report"
	"github.com/hardner/hardner/internal/runner"
)

type scanOptions struct {
	target        string
	sshKey        string
	sshPasswdIn   bool
	knownHosts    string
	output        string
	markdown      string
	auditLog      string
	only          []string
	skip          []string
	severityMin   string
	timeout       time.Duration
	allowWrite    bool // reserved; rejects with error if true
}

func newScanCmd() *cobra.Command {
	o := &scanOptions{}
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Run the audit and emit JSON + Markdown reports",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(cmd.Context(), o)
		},
	}
	cmd.Flags().StringVar(&o.target, "target", "local", "audit target: 'local' or 'ssh://user@host[:port]'")
	cmd.Flags().StringVar(&o.sshKey, "ssh-key", "", "path to SSH private key (for ssh:// targets)")
	cmd.Flags().BoolVar(&o.sshPasswdIn, "ssh-password-stdin", false, "read SSH password from stdin")
	cmd.Flags().StringVar(&o.knownHosts, "known-hosts", "", "path to known_hosts file (omit for TOFU)")
	cmd.Flags().StringVar(&o.output, "output", "report.json", "JSON report output path")
	cmd.Flags().StringVar(&o.markdown, "markdown", "report.md", "Markdown report output path")
	cmd.Flags().StringVar(&o.auditLog, "audit-log", "hardner-audit.jsonl", "audit log output path (every command/file read is recorded)")
	cmd.Flags().StringSliceVar(&o.only, "only", nil, "comma-separated category allowlist (users,processes,network,system,persistence,logs)")
	cmd.Flags().StringSliceVar(&o.skip, "skip", nil, "comma-separated category skiplist")
	cmd.Flags().StringVar(&o.severityMin, "severity-threshold", "", "filter findings below this severity (info,low,medium,high,critical)")
	cmd.Flags().DurationVar(&o.timeout, "timeout", 5*time.Minute, "overall scan timeout")
	cmd.Flags().BoolVar(&o.allowWrite, "allow-write", false, "reserved for future remediation modes; not implemented")
	return cmd
}

func runScan(parentCtx context.Context, o *scanOptions) error {
	if o.allowWrite {
		return errors.New("--allow-write is reserved and not implemented; this build is read-only")
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(parentCtx, o.timeout)
	defer cancel()

	sigCtx, sigCancel := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer sigCancel()

	auditLogger, err := audit.Open(o.auditLog, o.target)
	if err != nil {
		return fmt.Errorf("audit log: %w", err)
	}
	defer auditLogger.Close()

	r, err := buildRunner(o, auditLogger)
	if err != nil {
		return err
	}
	defer r.Close()

	hostname, _ := r.Hostname(sigCtx)
	osLine := readOSLine(sigCtx, r)
	kernel := readKernel(sigCtx, r)

	checks := check.Filter(o.only, o.skip)
	if len(checks) == 0 {
		return errors.New("no checks selected; review --only/--skip")
	}
	fmt.Fprintf(os.Stderr, "hardner: scanning %s (%d checks)\n", r.Target(), len(checks))

	started := time.Now()
	results := check.Run(sigCtx, r, checks, func(m check.Metadata, started bool) {
		if started {
			fmt.Fprintf(os.Stderr, "  → %s %s\n", m.ID, m.Title)
		}
	})
	finished := time.Now()

	var allFindings []finding.Finding
	var runs []report.CheckRun
	for _, res := range results {
		meta := metaForID(checks, res.CheckID)
		runs = append(runs, report.CheckRun{
			CheckID:    res.CheckID,
			Title:      meta.Title,
			Category:   string(meta.Category),
			DurationMS: res.Duration.Milliseconds(),
			Findings:   len(res.Findings),
			Error:      errString(res.Err),
		})
		allFindings = append(allFindings, res.Findings...)
	}
	allFindings = finding.Correlate(allFindings)

	if o.severityMin != "" {
		thresh := finding.ParseSeverity(o.severityMin)
		allFindings = filterBySeverity(allFindings, thresh)
	}

	rep := report.Build(report.Meta{
		Hostname:    hostname,
		Target:      r.Target(),
		OS:          osLine,
		Kernel:      kernel,
		ToolVersion: version,
		StartedAt:   started,
		FinishedAt:  finished,
		DurationMS:  finished.Sub(started).Milliseconds(),
	}, allFindings, runs, o.auditLog)

	if err := report.WriteJSON(o.output, rep); err != nil {
		return err
	}
	if o.markdown != "" {
		if err := report.WriteMarkdown(o.markdown, rep); err != nil {
			return err
		}
	}
	fmt.Fprintf(os.Stderr, "hardner: wrote %s and %s (%d findings)\n", o.output, o.markdown, len(rep.Findings)+len(rep.Correlations))
	return nil
}

func buildRunner(o *scanOptions, log *audit.Logger) (runner.Runner, error) {
	if o.target == "local" || o.target == "" {
		return runner.NewLocal(log), nil
	}
	cfg, err := runner.ParseTarget(o.target)
	if err != nil {
		return nil, err
	}
	cfg.KeyPath = o.sshKey
	cfg.KnownHostsFile = o.knownHosts
	if o.sshPasswdIn {
		pw, err := io.ReadAll(os.Stdin)
		if err != nil {
			return nil, fmt.Errorf("read ssh password: %w", err)
		}
		cfg.Password = strings.TrimRight(string(pw), "\r\n")
	}
	return runner.NewSSH(cfg, log)
}

func readOSLine(ctx context.Context, r runner.Runner) string {
	raw, err := r.ReadFile(ctx, "/etc/os-release")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			v := strings.TrimPrefix(line, "PRETTY_NAME=")
			return strings.Trim(v, `"`)
		}
	}
	return ""
}

func readKernel(ctx context.Context, r runner.Runner) string {
	res, err := r.Run(ctx, "uname -r")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(res.Stdout)
}

func metaForID(checks []check.Check, id string) check.Metadata {
	for _, c := range checks {
		if c.Meta().ID == id {
			return c.Meta()
		}
	}
	return check.Metadata{ID: id}
}

func errString(e error) string {
	if e == nil {
		return ""
	}
	return e.Error()
}

func filterBySeverity(fs []finding.Finding, min finding.Severity) []finding.Finding {
	out := fs[:0]
	for _, f := range fs {
		if f.Severity.Rank() >= min.Rank() {
			out = append(out, f)
		}
	}
	return out
}

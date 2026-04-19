// Package processes implements process-table inspection checks.
package processes

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/hardner/hardner/internal/check"
	"github.com/hardner/hardner/internal/finding"
	"github.com/hardner/hardner/internal/runner"
	"github.com/hardner/hardner/internal/standards"
)

type procEntry struct {
	PID     int
	PPID    int
	User    string
	CPU     float64
	Mem     float64
	Etime   string // wall clock since process started, e.g. 12-03:45:01
	Comm    string
	Args    string
}

func runPS(ctx context.Context, r runner.Runner) ([]procEntry, string, error) {
	res, err := r.Run(ctx, "ps -eo pid,ppid,user,pcpu,pmem,etime,comm,args --no-headers 2>/dev/null")
	if err != nil {
		return nil, "", err
	}
	if res.ExitCode != 0 {
		// Fallback for BSD-ish ps.
		res, err = r.Run(ctx, "ps -eo pid,ppid,user,pcpu,pmem,etime,comm,args 2>/dev/null")
		if err != nil {
			return nil, "", err
		}
	}
	var out []procEntry
	for _, raw := range strings.Split(res.Stdout, "\n") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		// 8 columns; the 8th absorbs spaces.
		fields := strings.Fields(raw)
		if len(fields) < 8 {
			continue
		}
		// Skip a header row if present.
		if _, err := strconv.Atoi(fields[0]); err != nil {
			continue
		}
		pid, _ := strconv.Atoi(fields[0])
		ppid, _ := strconv.Atoi(fields[1])
		cpu, _ := strconv.ParseFloat(fields[3], 64)
		mem, _ := strconv.ParseFloat(fields[4], 64)
		args := strings.Join(fields[7:], " ")
		out = append(out, procEntry{
			PID: pid, PPID: ppid, User: fields[2], CPU: cpu, Mem: mem, Etime: fields[5], Comm: fields[6], Args: args,
		})
	}
	return out, res.Stdout, nil
}

// expectedRootProcs are common, sanctioned root-owned binaries (basenames).
// A root process whose Comm is in this set is treated as expected.
var expectedRootProcs = map[string]bool{
	"systemd": true, "init": true, "kthreadd": true, "kworker": true, "ksoftirqd": true,
	"migration": true, "rcu_sched": true, "rcu_bh": true, "watchdog": true,
	"sshd": true, "cron": true, "crond": true, "rsyslogd": true, "systemd-journal": true,
	"systemd-logind": true, "systemd-udevd": true, "systemd-resolve": true, "systemd-timesyn": true,
	"systemd-network": true, "dbus-daemon": true, "polkitd": true, "agetty": true,
	"login": true, "auditd": true, "chronyd": true, "ntpd": true, "atd": true,
	"NetworkManager": true, "wpa_supplicant": true, "bash": true, "sh": true,
	"sudo": true, "snapd": true, "containerd": true, "dockerd": true, "kubelet": true,
}

type processInventoryCheck struct{}

func (processInventoryCheck) Meta() check.Metadata {
	return check.Metadata{
		ID:          "PROC-001",
		Title:       "Running process inventory",
		Category:    finding.CategoryProcesses,
		Description: "Captures the full process table for analyst review.",
		Standards: []finding.Reference{
			standards.NIST("CM-7", "Least Functionality"),
		},
	}
}

func (c processInventoryCheck) Run(ctx context.Context, r runner.Runner) ([]finding.Finding, error) {
	procs, raw, err := runPS(ctx, r)
	if err != nil {
		return nil, err
	}
	meta := c.Meta()
	return []finding.Finding{{
		ID:          meta.ID + "-INV",
		CheckID:     meta.ID,
		Title:       fmt.Sprintf("%d processes captured", len(procs)),
		Severity:    finding.SeverityInfo,
		Category:    meta.Category,
		Description: "Snapshot of `ps -eo pid,ppid,user,pcpu,pmem,etime,comm,args`.",
		Evidence:    raw,
		References:  meta.Standards,
	}}, nil
}

type rootProcsCheck struct{}

func (rootProcsCheck) Meta() check.Metadata {
	return check.Metadata{
		ID:          "PROC-002",
		Title:       "Unexpected root-owned processes",
		Category:    finding.CategoryProcesses,
		Description: "Flags root-owned processes whose command is not on a baseline allowlist of common system services.",
		Standards: []finding.Reference{
			standards.CIS("1.5.4", "Ensure prelink is not installed (least privilege baseline)"),
			standards.NIST("AC-6", "Least Privilege"),
		},
	}
}

func (c rootProcsCheck) Run(ctx context.Context, r runner.Runner) ([]finding.Finding, error) {
	procs, _, err := runPS(ctx, r)
	if err != nil {
		return nil, err
	}
	meta := c.Meta()
	var unexpected []procEntry
	for _, p := range procs {
		if p.User != "root" {
			continue
		}
		base := basename(p.Comm)
		if expectedRootProcs[base] {
			continue
		}
		// Kernel threads are surrounded by [].
		if strings.HasPrefix(p.Args, "[") && strings.HasSuffix(p.Args, "]") {
			continue
		}
		unexpected = append(unexpected, p)
	}
	if len(unexpected) == 0 {
		return []finding.Finding{{
			ID:          meta.ID + "-OK",
			CheckID:     meta.ID,
			Title:       "All root processes match the baseline allowlist",
			Severity:    finding.SeverityInfo,
			Category:    meta.Category,
			References:  meta.Standards,
		}}, nil
	}
	sort.Slice(unexpected, func(i, j int) bool { return unexpected[i].Comm < unexpected[j].Comm })
	if len(unexpected) > 50 {
		unexpected = unexpected[:50]
	}
	var ev strings.Builder
	for _, p := range unexpected {
		fmt.Fprintf(&ev, "pid=%d ppid=%d cpu=%.1f%% mem=%.1f%% etime=%s comm=%s args=%s\n", p.PID, p.PPID, p.CPU, p.Mem, p.Etime, p.Comm, p.Args)
	}
	return []finding.Finding{{
		ID:          meta.ID + "-UNK",
		CheckID:     meta.ID,
		Title:       fmt.Sprintf("%d root-owned processes are not on the baseline allowlist", len(unexpected)),
		Severity:    finding.SeverityMedium,
		Category:    meta.Category,
		Description: "Each listed process runs as root. Confirm whether root is required, or refactor to run as an unprivileged user.",
		Risk:        "A vulnerability in a root-owned long-running process is directly exploitable to full compromise.",
		Evidence:    ev.String(),
		Remediation: finding.Remediation{
			Description: "For each unexpected entry: identify the owning service, then either drop privileges (e.g. systemd User=, capabilities, ambient caps) or add to the baseline allowlist if legitimately required.",
			Steps: []string{
				"Identify owner: `systemctl status <pid>` or `ps -fp <pid>`",
				"Edit the relevant unit file (`systemctl edit <service>`) and add `User=` and `CapabilityBoundingSet=` directives.",
				"Restart the service: `systemctl restart <service>`",
			},
		},
		References: meta.Standards,
	}}, nil
}

type orphanCheck struct{}

func (orphanCheck) Meta() check.Metadata {
	return check.Metadata{
		ID:          "PROC-003",
		Title:       "Long-running orphaned processes",
		Category:    finding.CategoryProcesses,
		Description: "Detects processes whose parent is PID 1 (re-parented after parent died) and which have been alive for more than 7 days.",
		Standards: []finding.Reference{
			standards.NIST("SI-4", "System Monitoring"),
		},
	}
}

func (c orphanCheck) Run(ctx context.Context, r runner.Runner) ([]finding.Finding, error) {
	procs, _, err := runPS(ctx, r)
	if err != nil {
		return nil, err
	}
	meta := c.Meta()
	var orphans []procEntry
	for _, p := range procs {
		if p.PPID != 1 || p.PID == 1 {
			continue
		}
		days := etimeDays(p.Etime)
		if days < 7 {
			continue
		}
		// Skip well-known long-running daemons.
		if expectedRootProcs[basename(p.Comm)] {
			continue
		}
		orphans = append(orphans, p)
	}
	if len(orphans) == 0 {
		return []finding.Finding{{
			ID:          meta.ID + "-OK",
			CheckID:     meta.ID,
			Title:       "No suspicious long-running orphaned processes",
			Severity:    finding.SeverityInfo,
			Category:    meta.Category,
			References:  meta.Standards,
		}}, nil
	}
	var ev strings.Builder
	for _, p := range orphans {
		fmt.Fprintf(&ev, "pid=%d user=%s etime=%s comm=%s args=%s\n", p.PID, p.User, p.Etime, p.Comm, p.Args)
	}
	return []finding.Finding{{
		ID:          meta.ID + "-ORPHAN",
		CheckID:     meta.ID,
		Title:       fmt.Sprintf("%d long-running processes re-parented to PID 1", len(orphans)),
		Severity:    finding.SeverityMedium,
		Category:    meta.Category,
		Description: "These processes have been running for at least a week and were adopted by init. They may be legitimate daemons missing a service unit, or they may be persistence implants.",
		Risk:        "Attackers commonly fork-and-exit to detach a malicious process from its launcher; the resulting orphan persists until reboot.",
		Evidence:    ev.String(),
		Remediation: finding.Remediation{
			Description: "Investigate each entry. Confirm the binary path with /proc/<pid>/exe and verify the package owner with rpm -qf / dpkg -S.",
			Steps: []string{
				"`ls -l /proc/<pid>/exe`",
				"`dpkg -S $(readlink /proc/<pid>/exe)` or `rpm -qf $(readlink /proc/<pid>/exe)`",
				"If unknown: collect a memory image, then terminate with `kill -TERM <pid>`.",
			},
		},
		References: meta.Standards,
	}}, nil
}

func basename(p string) string {
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

// etimeDays parses ps etime strings like "01:23", "12:34:56", "5-12:34:56".
func etimeDays(et string) int {
	if i := strings.Index(et, "-"); i >= 0 {
		d, _ := strconv.Atoi(et[:i])
		return d
	}
	return 0
}

func init() {
	check.Register(processInventoryCheck{})
	check.Register(rootProcsCheck{})
	check.Register(orphanCheck{})
}

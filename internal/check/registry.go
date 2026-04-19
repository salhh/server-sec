package check

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hardner/hardner/internal/finding"
	"github.com/hardner/hardner/internal/runner"
)

var (
	regMu    sync.RWMutex
	registry = map[string]Check{}
)

// Register adds a check to the global registry. Intended to be called from
// init() functions in the individual check packages. Panics on duplicate ID
// to surface programmer errors at startup.
func Register(c Check) {
	regMu.Lock()
	defer regMu.Unlock()
	id := c.Meta().ID
	if id == "" {
		panic("check.Register: empty Meta().ID")
	}
	if _, dup := registry[id]; dup {
		panic("check.Register: duplicate ID " + id)
	}
	registry[id] = c
}

// All returns every registered check, sorted by ID for deterministic output.
func All() []Check {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]Check, 0, len(registry))
	for _, c := range registry {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Meta().ID < out[j].Meta().ID })
	return out
}

// Filter returns checks whose category appears in `only` (when non-empty) and
// does not appear in `skip`. Both arguments accept category names like
// "users,network".
func Filter(only, skip []string) []Check {
	onlySet := toSet(only)
	skipSet := toSet(skip)
	var out []Check
	for _, c := range All() {
		cat := strings.ToLower(string(c.Meta().Category))
		if len(onlySet) > 0 && !onlySet[cat] {
			continue
		}
		if skipSet[cat] {
			continue
		}
		out = append(out, c)
	}
	return out
}

func toSet(xs []string) map[string]bool {
	out := map[string]bool{}
	for _, x := range xs {
		x = strings.ToLower(strings.TrimSpace(x))
		if x != "" {
			out[x] = true
		}
	}
	return out
}

// RunResult bundles findings with timing and error info for a single check.
type RunResult struct {
	CheckID  string
	Findings []finding.Finding
	Err      error
	Duration time.Duration
}

// Runner option to surface progress to the CLI.
type ProgressFn func(meta Metadata, started bool)

// Run executes the supplied checks sequentially against r and returns their
// aggregated results. Per-check panics are recovered into errors so a buggy
// module does not abort the whole scan.
func Run(ctx context.Context, r runner.Runner, checks []Check, progress ProgressFn) []RunResult {
	results := make([]RunResult, 0, len(checks))
	for _, c := range checks {
		meta := c.Meta()
		if progress != nil {
			progress(meta, true)
		}
		start := time.Now()
		res := RunResult{CheckID: meta.ID}
		func() {
			defer func() {
				if rec := recover(); rec != nil {
					res.Err = fmt.Errorf("panic in check %s: %v", meta.ID, rec)
				}
			}()
			f, err := c.Run(ctx, r)
			res.Findings = f
			res.Err = err
		}()
		res.Duration = time.Since(start)
		if progress != nil {
			progress(meta, false)
		}
		results = append(results, res)
	}
	return results
}

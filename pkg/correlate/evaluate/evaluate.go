// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package evaluate scores `gpuwarden correlate` on the synthetic scenarios:
// detection per scenario, false alarms per 1,000 GPU-hours, time to
// detection, and an ablation that removes one layer at a time and compares
// with each layer on its own.
//
// The scenarios are synthetic and were written by the same people as the
// rules. The numbers show that the code does what the rules say. They are not
// evidence that the rules detect real attacks.
package evaluate

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/correlate/scenario"
	"github.com/gustcol/gpuwarden/pkg/lists"
)

// DefaultSeeds are the seeds of the reported evaluation. The rules and their
// thresholds were written and adjusted with seeds 1 to 3 only. Seeds 101 to
// 105, 201 to 205, 301 to 305 and 401 to 405 were used for earlier reported runs and are
// spent: the rules changed after each.
var DefaultSeeds = []int64{501, 502, 503, 504, 505}

// Variant is one detector configuration of the ablation.
type Variant struct {
	Name string
	Drop []correlate.Layer
}

// Variants returns the full detector, the four with one layer removed, and
// the four with one layer only.
func Variants() []Variant {
	out := []Variant{{Name: "all four layers"}}
	for _, l := range correlate.Layers {
		out = append(out, Variant{"without " + string(l), []correlate.Layer{l}})
	}
	for _, keep := range correlate.Layers {
		v := Variant{Name: string(keep) + " only"}
		for _, l := range correlate.Layers {
			if l != keep {
				v.Drop = append(v.Drop, l)
			}
		}
		out = append(out, v)
	}
	return out
}

// Cell is one scenario under one variant, over all seeds.
type Cell struct {
	Scenario     string    `json:"scenario"`
	Kind         string    `json:"kind"`
	Runs         int       `json:"runs"`
	DetectedMed  int       `json:"detectedAtMedium"` // runs with a matching finding rated medium or high
	DetectedLow  int       `json:"detectedAtLow"`    // runs with a matching finding of any severity
	Severities   []string  `json:"severities"`       // best matching severity per run, "miss" if none
	TTDSeconds   []float64 `json:"timeToDetectionSeconds"`
	FalseMed     int       `json:"falseAlarmsAtMedium"`
	FalseLow     int       `json:"falseAlarmsAtLow"`
	Related      int       `json:"relatedFindings"` // other findings about the attacked workload, not counted either way
	NotEvaluated int       `json:"expectedRuleNotEvaluated"`
	GPUHours     float64   `json:"gpuHours"`
}

// VariantResult is one row of the ablation.
type VariantResult struct {
	Name        string  `json:"name"`
	Cells       []Cell  `json:"scenarios"`
	AttackRuns  int     `json:"attackRuns"`
	DetectedMed int     `json:"detectedAtMedium"`
	DetectedLow int     `json:"detectedAtLow"`
	FalseMed    int     `json:"falseAlarmsAtMedium"`
	FalseLow    int     `json:"falseAlarmsAtLow"`
	GPUHours    float64 `json:"gpuHours"`
	FalseMedK   float64 `json:"falseAlarmsAtMediumPer1000GPUHours"`
	FalseLowK   float64 `json:"falseAlarmsAtLowPer1000GPUHours"`
}

// Result is a whole evaluation.
type Result struct {
	Seeds    []int64         `json:"seeds"`
	Variants []VariantResult `json:"variants"`
}

// matches reports whether a finding is about the labelled attack.
func matches(f correlate.Finding, l scenario.Labels) bool {
	return f.ID == l.Rule && sameTarget(f, l)
}

func sameTarget(f correlate.Finding, l scenario.Labels) bool {
	if l.Kind != scenario.KindAttack || f.Entities.Node != l.Node {
		return false
	}
	if l.Pod != "" && (f.Entities.Pod != l.Pod || f.Entities.Namespace != l.Namespace) {
		return false
	}
	return !f.Window.End.Before(l.Start.Add(-time.Minute)) && !f.Window.Start.After(l.End.Add(time.Minute))
}

type runResult struct {
	scenario string
	labels   scenario.Labels
	reports  []correlate.Report // one per variant
	err      error
}

// Run generates every scenario for every seed and scores every variant.
func Run(seeds []int64, names []string) (Result, error) {
	return run(seeds, names, false)
}

// RunWithTrackers is Run with the trackers of each scenario named as known
// peers.
func RunWithTrackers(seeds []int64, names []string) (Result, error) {
	return run(seeds, names, true)
}

func run(seeds []int64, names []string, trackers bool) (Result, error) {
	if len(names) == 0 {
		names = scenario.Names()
	}
	variants := Variants()
	type job struct {
		name string
		seed int64
	}
	var jobs []job
	for _, n := range names {
		for _, s := range seeds {
			jobs = append(jobs, job{n, s})
		}
	}
	results := make([]runResult, len(jobs))
	var wg sync.WaitGroup
	sem := make(chan struct{}, runtime.NumCPU())
	for i, j := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = runOne(j.name, j.seed, variants, trackers)
		}()
	}
	wg.Wait()

	res := Result{Seeds: seeds}
	for vi, v := range variants {
		vr := VariantResult{Name: v.Name}
		cells := map[string]*Cell{}
		for _, r := range results {
			if r.err != nil {
				return Result{}, fmt.Errorf("%s: %w", r.scenario, r.err)
			}
			c := cells[r.scenario]
			if c == nil {
				c = &Cell{Scenario: r.scenario, Kind: r.labels.Kind, Severities: []string{}, TTDSeconds: []float64{}}
				cells[r.scenario] = c
			}
			score(c, r.reports[vi], r.labels)
		}
		for _, n := range names {
			c := cells[n]
			vr.Cells = append(vr.Cells, *c)
			vr.GPUHours += c.GPUHours
			vr.FalseMed += c.FalseMed
			vr.FalseLow += c.FalseLow
			if c.Kind == scenario.KindAttack {
				vr.AttackRuns += c.Runs
				vr.DetectedMed += c.DetectedMed
				vr.DetectedLow += c.DetectedLow
			}
		}
		if vr.GPUHours > 0 {
			vr.FalseMedK = float64(vr.FalseMed) / vr.GPUHours * 1000
			vr.FalseLowK = float64(vr.FalseLow) / vr.GPUHours * 1000
		}
		res.Variants = append(res.Variants, vr)
	}
	return res, nil
}

func runOne(name string, seed int64, variants []Variant, trackers bool) runResult {
	r := runResult{scenario: name}
	out, err := scenario.Generate(scenario.Options{Name: name, Seed: seed})
	if err != nil {
		r.err = err
		return r
	}
	r.labels = out.Labels
	ds, err := out.Dataset()
	if err != nil {
		r.err = err
		return r
	}
	cfg := correlate.DefaultConfig()
	cfg.PlatformTenants, cfg.SlurmNodes, cfg.HostAllow = out.Labels.PlatformTenants, out.Labels.SlurmNodes, out.Labels.HostAllow
	// The CPU scenarios come with a pool list, which the rule they test reads.
	if len(out.Events) > 0 {
		if cfg.Lists, err = loadList(out.Lists); err != nil {
			r.err = err
			return r
		}
	}
	if trackers {
		cfg.KnownPeers = out.Labels.Trackers
	}
	for _, v := range variants {
		d := ds
		for _, l := range v.Drop {
			d = d.Without(l)
		}
		r.reports = append(r.reports, correlate.Analyze(d, cfg))
	}
	return r
}

// loadList reads the text of a list file.
func loadList(text string) (*lists.Lists, error) {
	f, err := os.CreateTemp("", "lists-*.yaml")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(text)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	return lists.Load(f.Name())
}

func score(c *Cell, rep correlate.Report, l scenario.Labels) {
	c.Runs++
	c.GPUHours += l.GPUHours
	best := anomaly.Severity("")
	var detect time.Time
	for _, f := range rep.Findings {
		switch {
		case matches(f, l):
			if f.Severity.Rank() > best.Rank() || (f.Severity == best && f.DetectableAt.Before(detect)) {
				best, detect = f.Severity, f.DetectableAt
			}
		case sameTarget(f, l):
			c.Related++
		default:
			c.FalseLow++
			if f.Severity.Rank() >= anomaly.Medium.Rank() {
				c.FalseMed++
			}
		}
	}
	if l.Kind != scenario.KindAttack {
		return
	}
	for _, s := range rep.Rules {
		if s.ID == l.Rule && s.Status == correlate.StatusNotEvaluated {
			c.NotEvaluated++
		}
	}
	if best == "" {
		c.Severities = append(c.Severities, "miss")
		return
	}
	c.Severities = append(c.Severities, string(best))
	c.DetectedLow++
	if best.Rank() >= anomaly.Medium.Rank() {
		c.DetectedMed++
	}
	ttd := detect.Sub(l.Start).Seconds()
	if ttd < 0 {
		ttd = 0
	}
	c.TTDSeconds = append(c.TTDSeconds, ttd)
}

func median(v []float64) (float64, bool) {
	if len(v) == 0 {
		return 0, false
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	if len(s)%2 == 1 {
		return s[len(s)/2], true
	}
	return (s[len(s)/2-1] + s[len(s)/2]) / 2, true
}

func tally(sev []string) string {
	n := map[string]int{}
	for _, s := range sev {
		n[s]++
	}
	var parts []string
	for _, s := range []string{"high", "medium", "low", "miss"} {
		if n[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n[s], s))
		}
	}
	return strings.Join(parts, ", ")
}

// WriteText prints the result as two Markdown tables.
func WriteText(w io.Writer, res Result) {
	full := res.Variants[0]
	fmt.Fprintf(w, "Seeds: %v. An alarm is a finding rated medium or high.\n\n", res.Seeds)
	fmt.Fprintf(w, "Per scenario, %s:\n\n", full.Name)
	fmt.Fprintln(w, "| Scenario | Kind | Runs | Detected (alarm) | Detected (any severity) | Best severity per run | Median time to detection | False alarms | Low findings off target |")
	fmt.Fprintln(w, "|---|---|---|---|---|---|---|---|---|")
	for _, c := range full.Cells {
		det, any, sev, ttd := "n/a", "n/a", "n/a", "n/a"
		if c.Kind == scenario.KindAttack {
			det, any, sev = fmt.Sprintf("%d/%d", c.DetectedMed, c.Runs), fmt.Sprintf("%d/%d", c.DetectedLow, c.Runs), tally(c.Severities)
			if m, ok := median(c.TTDSeconds); ok {
				ttd = (time.Duration(m) * time.Second).String()
			}
		}
		fmt.Fprintf(w, "| %s | %s | %d | %s | %s | %s | %s | %d | %d |\n", c.Scenario, c.Kind, c.Runs, det, any, sev, ttd, c.FalseMed, c.FalseLow-c.FalseMed)
	}
	fmt.Fprintf(w, "\nTotals, %s: %d of %d attack runs raised an alarm, %d of %d produced a finding of any severity; %d false alarms in %.0f GPU-hours (%.1f per 1,000 GPU-hours), %d off-target findings of any severity (%.1f per 1,000 GPU-hours).\n\n",
		full.Name, full.DetectedMed, full.AttackRuns, full.DetectedLow, full.AttackRuns, full.FalseMed, full.GPUHours, full.FalseMedK, full.FalseLow, full.FalseLowK)

	fmt.Fprintln(w, "Ablation (attack runs detected, false alarms per 1,000 GPU-hours):")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| Layers | Detected (alarm) | Detected (any severity) | False alarms /1,000 GPU-h | Any off-target finding /1,000 GPU-h | Attack runs whose rule was not evaluated |")
	fmt.Fprintln(w, "|---|---|---|---|---|---|")
	bestSingle := -1
	for i, v := range res.Variants {
		ne := 0
		for _, c := range v.Cells {
			ne += c.NotEvaluated
		}
		fmt.Fprintf(w, "| %s | %d/%d | %d/%d | %.1f | %.1f | %d |\n", v.Name, v.DetectedMed, v.AttackRuns, v.DetectedLow, v.AttackRuns, v.FalseMedK, v.FalseLowK, ne)
		if strings.HasSuffix(v.Name, " only") && (bestSingle < 0 || v.DetectedLow > res.Variants[bestSingle].DetectedLow) {
			bestSingle = i
		}
	}
	if bestSingle >= 0 {
		b := res.Variants[bestSingle]
		fmt.Fprintf(w, "\nBest single layer: %s, with %d/%d alarms and %d/%d findings of any severity (%.1f off-target findings per 1,000 GPU-hours). A single layer can never raise an alarm, because one layer alone rates low.\n",
			b.Name, b.DetectedMed, b.AttackRuns, b.DetectedLow, b.AttackRuns, b.FalseLowK)
	}
}

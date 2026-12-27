// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Command synth writes synthetic recordings for trying GPUWarden without a
// cluster.
//
// Telemetry for `gpuwarden anomaly` (used by `make demo`):
//
//	go run ./tools/synth -out demo/telemetry.jsonl
//
// A cross-layer scenario for `gpuwarden correlate`: telemetry.jsonl,
// flows.jsonl, sacct.txt and, apart from them, labels.json. A scenario for the
// operator lists also writes lists.yaml, for correlate --lists:
//
//	go run ./tools/synth -scenario s2-obvious -seed 1 -dir out/s2
//	go run ./tools/synth -list
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/gustcol/gpuwarden/pkg/correlate/scenario"
	"github.com/gustcol/gpuwarden/pkg/events"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

func main() {
	out := flag.String("out", "", "file to write (default: stdout)")
	clean := flag.Bool("clean", false, "write a clean day, with no injected anomalies")
	name := flag.String("scenario", "", "write a cross-layer scenario instead (see -list); needs -dir")
	dir := flag.String("dir", "", "directory for the files of a scenario")
	seed := flag.Int64("seed", 1, "seed of the scenario")
	list := flag.Bool("list", false, "list the cross-layer scenarios")
	flag.Parse()

	if *list {
		for _, s := range slices.Concat(scenario.All, scenario.ListScenarios, scenario.RDMAScenarios, scenario.CPUScenarios) {
			fmt.Printf("%-20s %-7s %s\n", s.Name, s.Kind, s.Description)
		}
		return
	}
	if *name != "" {
		if *dir == "" {
			fail(fmt.Errorf("-scenario needs -dir"))
		}
		fail(writeScenario(*name, *seed, *dir))
		return
	}

	opts := telemetry.SynthOptions{Seed: 1}
	if !*clean {
		opts.Inject = []telemetry.Injection{
			{Kind: telemetry.InjectUsageNoRequest, Tenant: 0, Tick: 900, Duration: 5},
			{Kind: telemetry.InjectProcessNoRequest, Tenant: 1, Tick: 1000, Duration: 5},
			{Kind: telemetry.InjectSpike, Tenant: 2, Tick: 1100, Duration: 5},
			{Kind: telemetry.InjectOtherNode, Tenant: 0, Tick: 1200, Duration: 5},
		}
	}
	w := os.Stdout
	if *out != "" {
		f, err := os.Create(*out)
		fail(err)
		defer f.Close()
		w = f
	}
	tw := telemetry.NewWriter(w)
	for _, r := range telemetry.Synthetic(opts) {
		fail(tw.Write(r))
	}
}

func fail(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// writeScenario writes the detector input and, as a separate file, the
// labels.
func writeScenario(name string, seed int64, dir string) error {
	o, err := scenario.Generate(scenario.Options{Name: name, Seed: seed})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	lines := func(file string, n int, item func(i int) any) error {
		f, err := os.Create(filepath.Join(dir, file))
		if err != nil {
			return err
		}
		enc := json.NewEncoder(f)
		for i := 0; i < n; i++ {
			if err := enc.Encode(item(i)); err != nil {
				f.Close()
				return err
			}
		}
		return f.Close()
	}
	if err := lines("telemetry.jsonl", len(o.Telemetry), func(i int) any { return o.Telemetry[i] }); err != nil {
		return err
	}
	if err := lines("flows.jsonl", len(o.Flows), func(i int) any { return o.Flows[i] }); err != nil {
		return err
	}
	if len(o.Events) > 0 {
		f, err := os.Create(filepath.Join(dir, "events.jsonl"))
		if err != nil {
			return err
		}
		w := events.NewWriter(f)
		for _, e := range o.Events {
			if err := w.Write(e); err != nil {
				f.Close()
				return err
			}
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "sacct.txt"), []byte(o.Sacct), 0o644); err != nil {
		return err
	}
	if o.Lists != "" {
		if err := os.WriteFile(filepath.Join(dir, "lists.yaml"), []byte(o.Lists), 0o644); err != nil {
			return err
		}
	}
	if len(o.RDMA) > 0 {
		if err := lines("rdma.jsonl", len(o.RDMA), func(i int) any { return o.RDMA[i] }); err != nil {
			return err
		}
	}
	labels, err := json.MarshalIndent(o.Labels, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "labels.json"), append(labels, '\n'), 0o644)
}

// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Command correlate-eval scores `gpuwarden correlate` on the synthetic
// scenarios and prints the tables of docs/CORRELATE.md. It reads and
// contacts nothing.
//
//	go run ./tools/correlate-eval
//	go run ./tools/correlate-eval -seeds 201,202,203 -json eval.json
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/correlate/evaluate"
)

func main() {
	seedList := flag.String("seeds", "", "comma separated seeds (default: the documented evaluation seeds)")
	only := flag.String("scenarios", "", "comma separated scenario names (default: all)")
	jsonOut := flag.String("json", "", "also write the result as JSON to this file")
	trackers := flag.Bool("name-trackers", false, "name each scenario's tracker and metrics servers as known peers")
	flag.Parse()

	seeds := evaluate.DefaultSeeds
	if *seedList != "" {
		seeds = nil
		for _, s := range strings.Split(*seedList, ",") {
			n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
			if err != nil {
				fmt.Fprintln(os.Stderr, "error: -seeds must be a comma separated list of integers")
				os.Exit(2)
			}
			seeds = append(seeds, n)
		}
	}
	var names []string
	for _, s := range strings.Split(*only, ",") {
		if s = strings.TrimSpace(s); s != "" {
			names = append(names, s)
		}
	}
	run := evaluate.Run
	if *trackers {
		run = evaluate.RunWithTrackers
	}
	res, err := run(seeds, names)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	evaluate.WriteText(os.Stdout, res)
	if len(names) == 0 {
		accounts, err := evaluate.RunAccounts(seeds)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(2)
		}
		fmt.Println("\nXLR-007, the highest severity per seed:")
		fmt.Println()
		evaluate.WriteAccounts(os.Stdout, accounts)
	}
	if *jsonOut != "" {
		data, err := json.MarshalIndent(res, "", "  ")
		if err == nil {
			err = os.WriteFile(*jsonOut, append(data, '\n'), 0o644)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(2)
		}
	}
}

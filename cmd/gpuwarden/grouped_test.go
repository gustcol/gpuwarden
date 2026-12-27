// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// On a cluster that shares every GPU, GPW-110 has a finding for each node. The
// JSON report keeps them apart, and people read one line.
func TestSharedGPUNodesAreGroupedForPeople(t *testing.T) {
	run := func(nodes int) (stdout, json, html string) {
		dir, out := t.TempDir(), t.TempDir()
		from := "../../test/fixtures/slurm/bad"
		files, err := os.ReadDir(from)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if f.IsDir() {
				if err := os.CopyFS(filepath.Join(dir, f.Name()), os.DirFS(filepath.Join(from, f.Name()))); err != nil {
					t.Fatal(err)
				}
				continue
			}
			data, err := os.ReadFile(filepath.Join(from, f.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if f.Name() == "scontrol-show-node.txt" {
				data = nil
				for i := range nodes {
					data = append(data, fmt.Sprintf("NodeName=n%02d Gres=gpu:a100:4,shard:32 State=IDLE\n", i)...)
				}
			}
			if f.Name() == "gres.conf" {
				data = []byte("NodeName=n[00-99] Name=gpu File=/dev/nvidia0\n")
			}
			if err := os.WriteFile(filepath.Join(dir, f.Name()), data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		js, page := filepath.Join(out, "r.json"), filepath.Join(out, "r.html")
		_, stdout, _ = capture(t, func() int {
			return scan([]string{"--slurm-dir", dir, "--json", js, "--html", page})
		})
		a, _ := os.ReadFile(js)
		b, _ := os.ReadFile(page)
		return stdout, string(a), string(b)
	}
	const each = "exposes shard GRES"
	for _, c := range []struct{ nodes, lines int }{{3, 3}, {40, 0}} {
		text, json, html := run(c.nodes)
		if got := strings.Count(json, each); got != c.nodes {
			t.Errorf("%d nodes: %d findings in JSON", c.nodes, got)
		}
		for form, s := range map[string]string{"text": text, "HTML": html} {
			if got := strings.Count(s, each); got != c.lines {
				t.Errorf("%d nodes: %d single findings in %s, want %d", c.nodes, got, form, c.lines)
			}
			if got := strings.Count(s, "40 GPU nodes expose shard GRES"); (got == 1) != (c.nodes == 40) {
				t.Errorf("%d nodes: %d grouped findings in %s", c.nodes, got, form)
			}
		}
		if c.nodes == 40 {
			if !strings.Contains(text, "n00, n01") || !strings.Contains(text, "and 30 more") {
				t.Errorf("text does not name the first nodes:\n%s", text)
			}
			if !strings.Contains(html, "n39") {
				t.Error("HTML does not name every node")
			}
		}
	}
}

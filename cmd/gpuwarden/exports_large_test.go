// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func exportOf(t *testing.T, flagName, path string) (int, []byte) {
	t.Helper()
	code, _, _ := capture(t, func() int { return run([]string{"scan", "--dir", "../../test/fixtures/bad", flagName, path}) })
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return code, data
}

// Each export recognizes its own file at any size, and keeps one that holds
// anything else, wherever it is. 9 MiB in the middle is past what was once the
// only part not looked at.
func TestLargeExportsAreReplaced(t *testing.T) {
	foreign := map[string]string{
		"--ocsf":         `{"class_uid":2004,"metadata":{"product":{"name":"Other"}}}` + "\n",
		"--openreports":  "---\nkind: ConfigMap\n",
		"--policyreport": "---\nkind: ConfigMap\n",
	}
	for flagName, other := range foreign {
		t.Run(flagName, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "export")
			code, own := exportOf(t, flagName, path)
			if code != 1 {
				t.Fatalf("first scan: exit %d", code)
			}
			large := bytes.Repeat(own, 5<<20/len(own)+1)
			if len(large) <= maxRecord {
				t.Fatal("not larger than one record may be")
			}
			if err := os.WriteFile(path, large, 0o600); err != nil {
				t.Fatal(err)
			}
			if code, got := exportOf(t, flagName, path); code != 1 || len(got) >= len(large) {
				t.Fatalf("over our own file of %d bytes: exit %d", len(large), code)
			}
			mine := []byte(strings.Repeat("mine: keep me\n", 1000))
			for name, file := range map[string][]byte{
				"not ours":                    []byte("x\n"),
				"blank lines only":            []byte("\n\n"),
				"ours after foreign text":     slices.Concat(mine, own),
				"one line added to ours":      slices.Concat(own, []byte("mine: keep me\n")),
				"cut in the last record":      own[:len(own)-20],
				"foreign record, small file":  slices.Concat(own, []byte(other), own),
				"foreign record, large file":  slices.Concat(large, []byte(other), large),
				"zero bytes in the middle":    slices.Concat(large, make([]byte, 9<<20), large),
				"a record longer than we cut": slices.Concat(own, []byte(strings.Repeat(" ", maxRecord+1)), own),
			} {
				if err := os.WriteFile(path, file, 0o600); err != nil {
					t.Fatal(err)
				}
				if code, got := exportOf(t, flagName, path); code != 2 || !bytes.Equal(got, file) {
					t.Errorf("%s: exit %d, changed: %t", name, code, !bytes.Equal(got, file))
				}
			}
		})
	}
}

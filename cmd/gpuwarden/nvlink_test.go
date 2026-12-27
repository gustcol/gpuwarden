// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScanNVLink(t *testing.T) {
	write := func(tenantB string) string {
		dir := t.TempDir()
		for name, data := range map[string]string{
			"tenants.yaml": "tenants:\n  a:\n    - location: \"1.1.1.1\"\n  " + tenantB + ":\n    - location: \"1.1.1.2\"\n",
			"partitions.txt": "ID Name Num of GPUs Health Resiliency mode Multicast groups limit Partition type\n-- --\n" +
				"1 p 2 healthy adaptive_bandwidth 0 gpuuid_based\n",
			"partition-1.txt": "name p\nnum-gpus 2\n\nlocations\n====\n GPU Location UUID\n ---- ----\n 1.1.1.1 5\n 1.1.1.2 6\n",
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	shared := write("b")
	for name, c := range map[string]struct {
		args []string
		code int
	}{
		"shared":       {[]string{"--nvlink-dir", shared}, 1},
		"empty folder": {[]string{"--nvlink-dir", t.TempDir()}, 3},
		"two sources":  {[]string{"--nvlink-dir", shared, "--dir", shared}, 2},
		"lustre too":   {[]string{"--nvlink-dir", shared, "--lustre-dir", shared}, 2},
		"sarif":        {[]string{"--nvlink-dir", shared, "--sarif", filepath.Join(t.TempDir(), "x")}, 2},
		"tenant label": {[]string{"--nvlink-dir", shared, "--tenant-label", "a/b"}, 2},
	} {
		if got := scan(c.args); got != c.code {
			t.Errorf("%s: exit %d, want %d", name, got, c.code)
		}
	}
}

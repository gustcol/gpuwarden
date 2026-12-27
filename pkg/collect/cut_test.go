// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/model"
)

func TestSlurmFromDirCutLastLine(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(SlurmFilePartition, "PartitionName=a AllowGroups=x Nodes=n1\nPartitionName=b AllowGroups=AL")
	write(SlurmFileNode, "NodeName=n1 Gres=gpu")
	write(SlurmFileCgroup, "ConstrainDevices=yes")
	res, err := SlurmFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !res.PartlyRead[model.KindSlurmPartition] || !strings.Contains(res.Details[model.KindSlurmPartition], "cut off") {
		t.Errorf("partition: %v %v", res.PartlyRead, res.Details)
	}
	// Nothing was left of the node file.
	if !res.NotCollected[model.KindSlurmNode] || !strings.Contains(res.Details[model.KindSlurmNode], "cut off") {
		t.Errorf("node: %v %v", res.NotCollected, res.Details)
	}
	for _, r := range res.Resources {
		if r.Name() == "b" {
			t.Errorf("the cut partition was used")
		}
	}
	// A configuration file without a final line break is ordinary.
	if res.NotCollected[model.KindSlurmCgroup] || res.PartlyRead[model.KindSlurmCgroup] {
		t.Errorf("cgroup.conf: %v", res.Details)
	}
}

func TestFabricFromDirCutLastLine(t *testing.T) {
	scan := func(t *testing.T, file, text string) string {
		t.Helper()
		dir := t.TempDir()
		entries, err := os.ReadDir("../../test/fixtures/fabric/good")
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			data, err := os.ReadFile(filepath.Join("../../test/fixtures/fabric/good", e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if e.Name() == file {
				data = []byte(text)
			}
			if err := os.WriteFile(filepath.Join(dir, e.Name()), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		res, err := FabricFromDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		var all []string
		for _, d := range res.Details {
			all = append(all, d)
		}
		return strings.Join(all, " ")
	}
	for name, c := range map[string]struct {
		file, text string
		cut        bool
	}{
		"partitions cut":      {FabricFilePartitions, "Default=0x7fff, ipoib : ALL=limited, SELF=full ;\na=0x8001 : ALL=fu", true},
		"partitions ended":    {FabricFilePartitions, "Default=0x7fff, ipoib : ALL=limited, SELF=full ;", false},
		"opensm.conf cut":     {FabricFileOpenSM, "part_enforce both\nm_key 0x12", true},
		"opensm.conf comment": {FabricFileOpenSM, "part_enforce both\n# end", true},
		"opensm.conf whole":   {FabricFileOpenSM, "part_enforce both\nm_key 0x12\n", false},
	} {
		if got := scan(t, c.file, c.text); strings.Contains(got, "cut off") != c.cut {
			t.Errorf("%s: %q", name, got)
		}
	}
}

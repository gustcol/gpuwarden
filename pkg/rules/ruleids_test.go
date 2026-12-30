// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// testdata/rule-ids.txt lists every rule id ever used. Products store these
// ids, so one is never given to another check and never disappears from the
// list: a retired rule leaves the catalogue and its line gets "retired".
func TestRuleIDsAreNeverReused(t *testing.T) {
	data, err := os.ReadFile("testdata/rule-ids.txt")
	if err != nil {
		t.Fatal(err)
	}
	type entry struct {
		check   string
		retired bool
	}
	known := map[string]entry{}
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if len(f) < 2 || (len(f) > 2 && f[2] != "retired") {
			t.Fatalf("cannot read line %q", line)
		}
		if _, dup := known[f[0]]; dup {
			t.Errorf("%s is listed twice", f[0])
		}
		known[f[0]] = entry{check: f[1], retired: len(f) > 2}
	}
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	slurm, err := rules.DefaultSlurm()
	if err != nil {
		t.Fatal(err)
	}
	fabric, err := rules.DefaultFabric()
	if err != nil {
		t.Fatal(err)
	}
	lustre, err := rules.DefaultLustre()
	if err != nil {
		t.Fatal(err)
	}
	nvlink, err := rules.DefaultNVLink()
	if err != nil {
		t.Fatal(err)
	}
	kvm, err := rules.DefaultKVM()
	if err != nil {
		t.Fatal(err)
	}
	bluefield, err := rules.DefaultBlueField()
	if err != nil {
		t.Fatal(err)
	}
	nfs, err := rules.DefaultNFS()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := rules.DefaultSlurmKeys()
	if err != nil {
		t.Fatal(err)
	}
	active := map[string]bool{}
	for _, r := range slices.Concat(rs, slurm, fabric, nfs, lustre, nvlink, bluefield, keys, kvm) {
		active[r.ID] = true
		switch e, ok := known[r.ID]; {
		case !ok:
			t.Errorf("%s is new: add the line \"%s %s\" to testdata/rule-ids.txt", r.ID, r.ID, r.Check)
		case e.retired:
			t.Errorf("%s was retired and must not come back", r.ID)
		case e.check != r.Check:
			t.Errorf("%s was the check %q and is now %q: use a new id", r.ID, e.check, r.Check)
		}
	}
	// UFM reports under the ids of the InfiniBand rules, with checks of its own.
	ufm, err := rules.DefaultUFM()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range ufm {
		if !active[r.ID] {
			t.Errorf("%s is only in the UFM catalogue: it needs a line of its own", r.ID)
		}
	}
	for id, e := range known {
		if !e.retired && !active[id] {
			t.Errorf("%s left the catalogue: mark its line \"retired\"", id)
		}
	}
}

// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

func hostPort(start, num, guid int) ufmPort {
	return ufmPort{GUID: fmt.Sprintf("%016x", guid), Name: fmt.Sprintf("%016x_%d", start, num), Description: ufmHostPort}
}

func listedGUIDs(ids ...int) map[string]bool {
	out := map[string]bool{}
	for _, id := range ids {
		out[formatGUID(uint64(id))] = true
	}
	return out
}

func TestUnmatchedPorts(t *testing.T) {
	for name, c := range map[string]struct {
		ports  []ufmPort
		listed []int
		want   int // ports left over
	}{
		// One listed GUID, seen once as a name prefix and once as a "guid".
		"one GUID through two fields": {[]ufmPort{hostPort(1, 1, 9), hostPort(2, 1, 1)}, []int{1}, 2},
		"both ports listed":           {[]ufmPort{hostPort(1, 1, 9), hostPort(2, 1, 1)}, []int{1, 2}, 0},
		// Two ports of one adapter whose "guid" is that of the node, which is
		// also the first port's.
		"dual port, both listed": {[]ufmPort{hostPort(1, 1, 1), hostPort(2, 2, 1)}, []int{1, 2}, 0},
		"dual port, first only":  {[]ufmPort{hostPort(1, 1, 1), hostPort(2, 2, 1)}, []int{1}, 2},
		"dual port, second only": {[]ufmPort{hostPort(1, 1, 1), hostPort(2, 2, 1)}, []int{2}, 1},
		"one name prefix twice":  {[]ufmPort{hostPort(1, 1, 1), hostPort(1, 2, 1)}, []int{1}, 2},
	} {
		if got := unmatchedPorts(c.ports, listedGUIDs(c.listed...), nil); len(got) != c.want {
			t.Errorf("%s: %d left over, want %d: %v", name, len(got), c.want, got)
		}
	}
}

// Whatever UFM lists, a listed GUID accounts for one port at most, and the
// order of the ports makes no difference.
func TestUnmatchedPortsProperty(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for run := range 20000 {
		pool := 1 + r.IntN(8)
		var ports []ufmPort
		for i := range r.IntN(10) {
			p := hostPort(1+r.IntN(pool), i+1, 1+r.IntN(pool))
			if r.IntN(5) == 0 {
				p.Description = ufmSwitchPort // no switch list, so it counts
			}
			ports = append(ports, p)
		}
		var ids []int
		for id := 1; id <= pool; id++ {
			if r.IntN(2) == 0 {
				ids = append(ids, id)
			}
		}
		listed := listedGUIDs(ids...)
		left := unmatchedPorts(ports, listed, nil)
		if accepted := len(ports) - len(left); accepted > len(ids) {
			t.Fatalf("run %d: %d ports accepted for %d listed GUIDs: %+v listed %v", run, accepted, len(ids), ports, ids)
		}
		r.Shuffle(len(ports), func(i, j int) { ports[i], ports[j] = ports[j], ports[i] })
		if again := unmatchedPorts(ports, listed, nil); !slices.Equal(left, again) {
			t.Fatalf("run %d depends on the order: %s / %s", run, strings.Join(left, "; "), strings.Join(again, "; "))
		}
	}
}

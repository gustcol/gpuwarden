// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package follow

import (
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/correlate"
)

// interner makes records that say the same share one copy of it. A recording
// repeats the same names every round, and without this the names take more
// memory than the rest.
//
// It keeps two generations and drops the older one when the newer is a window
// old, so that names that are gone do not stay.
type interner struct {
	now, old generation
	since    time.Time
}

type generation struct {
	strings map[string]string
	devices map[string][]string
	ints    map[int]*int
}

func (in *interner) turn(now time.Time, opt Options) {
	if in.since.IsZero() {
		in.since = now
	}
	// Also when a flood of names fills it before that.
	if now.Sub(in.since) > opt.Window || len(in.now.strings) > opt.MaxRecords/4 {
		in.old, in.now, in.since = in.now, generation{}, now
	}
}

// shared returns the copy of v that the generations hold under k, and whether
// neither held one.
func shared[K comparable, V any](now, old *map[K]V, k K, v V) (V, bool) {
	if got, ok := (*now)[k]; ok {
		return got, false
	}
	got, had := (*old)[k]
	if had {
		v = got
	}
	if *now == nil {
		*now = map[K]V{}
	}
	(*now)[k] = v
	return v, !had
}

// entry is about what a name takes beside its bytes.
const entry = 48

// record shares what it can of r and returns the bytes that r holds beside
// itself and that no record before it held. A tenant chooses names and how
// often they change, so these count against the limit.
func (in *interner) record(r *correlate.TRec) (held int) {
	for _, s := range []*string{&r.SchemaVersion, &r.Type, &r.Source, &r.Node, &r.Namespace, &r.Pod, &r.PodUID, &r.Container,
		&r.OwnerKind, &r.GPU, &r.GPUUUID, &r.GPUInstance, &r.GPUComputeInstance, &r.ContainerID, &r.Match, &r.Cgroup,
		&r.Comm, &r.Exe, &r.SlurmJob, &r.SystemdUnit, &r.State} {
		switch n := len(*s); {
		case n > longName:
			held += n
		case n > 0:
			v, fresh := shared(&in.now.strings, &in.old.strings, *s, *s)
			if *s = v; fresh {
				held += n + entry
			}
		}
	}
	for _, p := range []**int{&r.GPURequest, &r.PID, &r.Xid, &r.UID} {
		if *p != nil {
			*p, _ = shared(&in.now.ints, &in.old.ints, **p, *p)
		}
	}
	if k := strings.Join(r.Devices, "\x00"); k != "" {
		bytes := len(k) + 16*len(r.Devices)
		if len(k) > longName {
			held += bytes
		} else if v, fresh := shared(&in.now.devices, &in.old.devices, k, r.Devices); true {
			if r.Devices = v; fresh {
				held += bytes + entry
			}
		}
	}
	// What is not shared.
	held += len(r.PodNotRead) + len(r.SlurmStep) + len(r.SlurmReason) + 8*(len(r.GPUMinors)+len(r.CapMinors))
	for _, l := range [][]string{r.LargeClaims, r.UnreadClaims} {
		for _, s := range l {
			held += len(s) + 16
		}
	}
	return held
}

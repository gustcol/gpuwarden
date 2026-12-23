// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import "strings"

// shownMax is how many names a reason or a note spells out.
const shownMax = 3

// uniq counts distinct strings and keeps the first few to show. Names come
// from the tenant's side, so the list of them is never searched.
type uniq struct {
	seen    map[string]bool
	first   []string
	n       int
	lookups int // for the test of the cost
}

func (u *uniq) add(s string) {
	u.lookups++
	if u.seen[s] {
		return
	}
	if u.seen == nil {
		u.seen = map[string]bool{}
	}
	u.seen[s] = true
	u.n++
	if len(u.first) < shownMax {
		u.first = append(u.first, s)
	}
}

func (u *uniq) list(sep string) string {
	s := strings.Join(u.first, sep)
	if u.n > len(u.first) {
		s += sep + "..."
	}
	return s
}

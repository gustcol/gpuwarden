// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"strings"
	"testing"
)

func FuzzKnownSources(f *testing.F) {
	f.Add("# x\nuser-a 192.0.2.0/24\n* 2001:db8::1\n")
	f.Add("a b c\n")
	f.Fuzz(func(t *testing.T, in string) {
		known, err := readKnownSources(strings.NewReader(in))
		for _, k := range known {
			if err == nil && (k.User == "" || !k.Net.IsValid()) {
				t.Fatalf("%+v", k)
			}
		}
	})
}

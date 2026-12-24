// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import "testing"

// In a pod there is no kubeconfig to show a URL, and the service address has
// no path. With --kubeconfig or --context the account of the pod is not used.
func TestLivePagesWithTheAccountOfThePod(t *testing.T) {
	for _, c := range []struct {
		context string
		paged   bool
	}{{"", true}, {"other", false}} {
		p := podPages(map[string]string{"": lastPage})
		p.server = ""
		if _, _, err := pagedLive(p, Options{Context: c.context, inCluster: func() bool { return true }}); err != nil {
			t.Fatal(err)
		}
		if got := p.has("pods?limit="); got != c.paged {
			t.Errorf("context %q: paged %v, want %v", c.context, got, c.paged)
		}
	}
}

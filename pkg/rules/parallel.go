// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import "sync"

// inParallel runs the functions at the same time and returns when all have
// ended. A panic in one of them is raised again in the caller, because pkg/scan
// turns a panic of the scan into an error and could not catch it in another
// goroutine. Of several panics the first in the list counts. A function that
// ends its goroutine without returning counts as one, so its result is not
// taken for an empty one.
func inParallel(fs ...func()) {
	panics := make([]any, len(fs))
	var wg sync.WaitGroup
	for i, f := range fs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ended := false
			defer func() {
				if panics[i] = recover(); panics[i] == nil && !ended {
					panics[i] = "a check ended without a result"
				}
			}()
			f()
			ended = true
		}()
	}
	wg.Wait()
	for _, p := range panics {
		if p != nil {
			panic(p)
		}
	}
}

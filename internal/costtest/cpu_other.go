// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !darwin

package costtest

import "time"

const clock = "wall clock"

var began = time.Now()

// now is the time since the start of the process. There is no Getrusage here.
func now() time.Duration { return time.Since(began) }

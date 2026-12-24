// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

//go:build race

package costtest

// raceFactor is how much larger a limit is under the race detector. The
// tests of this repository need 3 to 11 times the CPU time there.
const raceFactor = 8

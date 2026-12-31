// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package follow

import "github.com/gustcol/gpuwarden/pkg/correlate"

// FairShare is fairShare.
var FairShare = fairShare

// Sampled is how many pod states are remembered.
func Sampled(f *Follower) int { return len(f.sampled) }

// SetParts makes the parts of a pod and of a node small enough for a test.
func SetParts(f *Follower, pod, node int) { f.podPart, f.nodePart = pod, node }

// Folded reports whether a process record is left out as one too many of its
// kind.
func Folded(f *Follower, r *correlate.TRec) bool { return f.folded(r) }

// Room is how many records the buffer of the window has space for, and how many
// it may grow to.
func Room(f *Follower) (has, most int) { return cap(f.recs), f.room() }

// Alike is how many kinds of processes are kept for folding.
func Alike(f *Follower) int { return len(f.alike) }

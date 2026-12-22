// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package events

import (
	"context"
	"time"
)

// Runner runs a read-only command and returns stdout. Tests pass a fake.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// Collector is one live source.
type Collector interface {
	Name() string // the Source value it writes
	Collect(ctx context.Context, since time.Time) ([]Event, error)
}

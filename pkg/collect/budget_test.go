// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const twoPods = "kind: Pod\nmetadata: {name: a}\n---\nkind: Pod\nmetadata: {name: b}\n"

func TestBudgetStopsAtEachLimit(t *testing.T) {
	// 100 values and 90 references to them: 9,000 values from 600 bytes.
	bomb := "kind: X\na: &a [" + strings.Repeat("x,", 100) + "]\nb: [" + strings.Repeat("*a ,", 90) + "]\n"
	dir := t.TempDir()
	cases := map[string]struct {
		data string
		b    Budget
	}{
		"bytes":   {twoPods, Budget{MaxBytes: 20}},
		"objects": {twoPods, Budget{MaxObjects: 1}},
		"values":  {bomb, Budget{MaxValues: 5000}},
	}
	for name, c := range cases {
		b := c.b
		if _, err := b.Decode(context.Background(), []byte(c.data)); !errors.Is(err, ErrLimit) {
			t.Errorf("%s: Decode err = %v, want ErrLimit", name, err)
		}
		if err := os.WriteFile(filepath.Join(dir, "x.yaml"), []byte(c.data), 0o644); err != nil {
			t.Fatal(err)
		}
		b = c.b
		if _, err := b.ScanDir(context.Background(), dir); !errors.Is(err, ErrLimit) {
			t.Errorf("%s: ScanDir err = %v, want ErrLimit", name, err)
		}
	}
	// Without limits nothing changes for the command.
	if res, err := Decode([]byte(twoPods)); err != nil || len(res) != 2 {
		t.Errorf("no limits: %d objects, err %v", len(res), err)
	}
}

func TestTooManyKeysIsASkippedDocument(t *testing.T) {
	doc := []byte("kind: X\napiVersion: v1\na: {b: 1, c: 1, d: 1, e: 1}\n---\nkind: X\napiVersion: v1\n")
	b := Budget{MaxKeys: 3}
	res, skipped, parsed, err := b.Manifest(context.Background(), "x.yaml", doc)
	if err != nil || parsed || len(res) != 0 || len(skipped) != 1 || !strings.Contains(skipped[0].Reason, "line 3") {
		t.Errorf("%v %v %v %v", res, skipped, parsed, err)
	}
	b = Budget{MaxKeys: 4}
	if res, _, _, err := b.Manifest(context.Background(), "x.yaml", doc); err != nil || len(res) != 2 {
		t.Errorf("%v %v", res, err)
	}
}

// The budget is for the whole scan, not for one manifest.
func TestBudgetAddsUpOverManifests(t *testing.T) {
	b := Budget{MaxObjects: 3}
	if _, err := b.Decode(context.Background(), []byte(twoPods)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Decode(context.Background(), []byte(twoPods)); !errors.Is(err, ErrLimit) {
		t.Errorf("err = %v, want ErrLimit", err)
	}
}

// stopAfter is a context that is canceled after n looks at it, so the test
// does not depend on timing.
type stopAfter struct {
	context.Context
	left int
}

func (c *stopAfter) Err() error {
	if c.left--; c.left < 0 {
		return context.Canceled
	}
	return nil
}

func TestCancelInsideOneLargeDocument(t *testing.T) {
	doc := []byte("kind: X\nlist:\n" + strings.Repeat("- some value\n", 20000))
	ctx := &stopAfter{Context: context.Background(), left: 5}
	if _, err := (&Budget{}).Decode(ctx, doc); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x.yaml"), doc, 0o644); err != nil {
		t.Fatal(err)
	}
	ctx.left = 5
	if _, err := (&Budget{}).ScanDir(ctx, dir); !errors.Is(err, context.Canceled) {
		t.Errorf("ScanDir err = %v, want context.Canceled", err)
	}
}

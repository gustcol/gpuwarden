// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"context"
	"errors"
	"fmt"

	"gopkg.in/yaml.v3"
)

// errKeys is returned for a document with a map over Budget.MaxKeys.
var errKeys = errors.New("a map has too many keys")

// checkTree looks at a parsed document before it is turned into maps, because
// that step is the expensive one: it copies what every alias points at, and it
// compares each key of a map with all the others.
func (b *Budget) checkTree(ctx context.Context, doc *yaml.Node, linesBefore int) error {
	if b.MaxValues <= 0 && b.MaxKeys <= 0 {
		return nil
	}
	w := treeWalk{ctx: ctx, b: b, linesBefore: linesBefore, sizes: map[*yaml.Node]int{}}
	n, err := w.size(doc)
	if err != nil {
		return err
	}
	if b.values += n; b.MaxValues > 0 && b.values > b.MaxValues {
		return b.tooManyValues()
	}
	return nil
}

func (b *Budget) tooManyValues() error {
	return fmt.Errorf("%w: more than %d values after YAML aliases are expanded", ErrLimit, b.MaxValues)
}

type treeWalk struct {
	ctx         context.Context
	b           *Budget
	steps       int
	linesBefore int
	sizes       map[*yaml.Node]int // of the values aliases point at
}

// size counts the values n decodes to, with aliases expanded. It visits every
// node once.
func (w *treeWalk) size(n *yaml.Node) (int, error) {
	if w.steps++; w.steps%4096 == 0 && w.ctx.Err() != nil {
		return 0, w.ctx.Err()
	}
	if n.Kind == yaml.AliasNode {
		if known, ok := w.sizes[n.Alias]; ok {
			return known, nil
		}
		return 1, nil // inside itself: the decoder refuses it
	}
	if n.Kind == yaml.MappingNode && w.b.MaxKeys > 0 && len(n.Content)/2 > w.b.MaxKeys {
		return 0, fmt.Errorf("line %d: %w", n.Line+w.linesBefore, errKeys)
	}
	total := 1
	for i, c := range n.Content {
		size, err := w.size(c)
		if err != nil {
			return 0, err
		}
		if n.Kind == yaml.MappingNode && i%2 == 0 {
			continue // keys do not count
		}
		if total += size; w.b.MaxValues > 0 && total > w.b.MaxValues {
			return 0, w.b.tooManyValues() // also keeps total from overflowing
		}
	}
	if n.Anchor != "" {
		w.sizes[n] = total
	}
	return total, nil
}

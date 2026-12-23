// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/model"
)

const (
	// maxDepth is how deep an object may be nested. The YAML parser stops at the
	// same depth, so only Objects can go past it.
	maxDepth = 10000
	// maxObjectValues is how many values one object may hold. The API server
	// takes no object over 1.5 MiB or so, which is far fewer.
	maxObjectValues = 1000000
	// maxKeys is how many keys one YAML map may have. The time to decode one
	// grows with the square of it.
	maxKeys = 1000
)

// loader reads the input through the same code as the command and lists what a
// rule would silently take for "not set" or never see.
type loader struct {
	ctx  context.Context
	b    *collect.Budget
	all  []model.Resource
	gaps []Gap
}

func load(ctx context.Context, in Input, opts Options) ([]model.Resource, []Gap, error) {
	l := &loader{ctx: ctx, b: &collect.Budget{MaxBytes: opts.MaxBytes, MaxObjects: opts.MaxObjects, MaxKeys: maxKeys}}
	b := l.b
	if b.MaxBytes == 0 {
		b.MaxBytes = defaultMaxBytes
	}
	if b.MaxObjects == 0 {
		b.MaxObjects = defaultMaxObjects
	}
	// Ordinary manifests have one value per ten bytes or so. The floor is for
	// small limits, where a dense list would otherwise trip it.
	b.MaxValues = int(min(max(b.MaxBytes/4, 10000), math.MaxInt32))

	if in.Dir != "" {
		b.Check = l.file
		dr, err := b.ScanDir(ctx, in.Dir)
		if err != nil {
			return nil, nil, err
		}
		l.skipped(dr.Skipped)
	}
	for i, m := range in.Manifests {
		name := m.Name
		if name == "" {
			name = fmt.Sprintf("manifest %d", i+1)
		}
		documents := b.Documents
		res, skipped, parsed, err := b.Manifest(ctx, name, m.Data)
		if err != nil {
			return nil, nil, err
		}
		l.skipped(skipped)
		l.add(name, res)
		if parsed && b.Documents == documents {
			l.gap(name, "is empty", GapEmpty)
		}
	}
	for i, obj := range in.Objects {
		name := fmt.Sprintf("object %d", i+1)
		res, skipped, err := b.Object(ctx, name, obj)
		if err != nil {
			return nil, nil, err
		}
		l.skipped(skipped)
		l.add(name, res)
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if len(l.all) == 0 {
		l.gap("", "no Kubernetes objects in the input, so nothing was checked", GapEmpty)
	}
	return collect.FilterConfigMaps(l.all, l.all...), l.gaps, nil
}

func (l *loader) gap(input, detail string, reason GapReason) {
	l.gaps = append(l.gaps, Gap{Input: input, Reason: reason, Detail: detail})
}

func (l *loader) skipped(list []collect.SkippedInput) {
	for _, s := range list {
		l.gap(s.Path, s.Reason, GapUnreadable)
	}
}

// file takes what one file of Input.Dir holds. Documents that are no Kubernetes
// objects, such as Helm values, are not in res.
func (l *loader) file(name string, res []model.Resource) []model.Resource {
	l.add(name, res)
	return nil // they are in l.all
}

// add keeps the objects the rules can read in full. The others are gaps, and
// are only kept when the part that can be read is worth looking at.
func (l *loader) add(name string, res []model.Resource) {
	for _, r := range res {
		if l.ctx.Err() != nil {
			return
		}
		why, whole := l.inspect(r)
		if why != "" {
			at := name
			if id := objectName(r); id != "" {
				at += ", " + id
			}
			reason := GapNotWhole
			if !whole {
				reason = GapUnreadable
			}
			l.gap(at, why, reason)
		}
		if whole {
			l.all = append(l.all, r)
		}
	}
}

// inspect says what is wrong with an object, and whether the rules may still
// look at it.
func (l *loader) inspect(r model.Resource) (why string, keep bool) {
	// First, because everything else may walk the object.
	w := walk{ctx: l.ctx}
	if err := w.value(map[string]any(r), 0); err != nil {
		return err.Error() + " and was not checked", false
	}
	kind := r.Kind()
	items, hasItems := r["items"]
	named := model.Str(r, "metadata", "name") != "" || model.Str(r, "metadata", "generateName") != ""
	switch {
	case strings.HasSuffix(kind, "List") && !named && hasItems && items == nil:
		return "", false // an empty list as Go clients write it
	case strings.HasSuffix(kind, "List") && !named:
		return "is a list without readable items", false
	case w.unreadable != "":
		return w.unreadable + ", so the rules could not see that part", true
	case model.IsWorkload(r):
		if spec, _ := model.PodSpec(r); len(model.Slice(spec, "containers")) == 0 {
			return "has no containers, so it is not a whole " + kind, true
		}
	}
	return "", true
}

func objectName(r model.Resource) string {
	name := r.Name()
	if ns := r.Namespace(); ns != "" {
		name = ns + "/" + name
	}
	return strings.TrimSpace(r.Kind() + " " + name)
}

var (
	errDepth  = errors.New("is nested too deep")
	errValues = fmt.Errorf("holds more than %d values", maxObjectValues)
)

// walk visits the values of one object, at most maxObjectValues of them.
// Objects from memory can share values, so a small one can take forever, and
// one that holds itself has no end.
type walk struct {
	ctx   context.Context
	steps int
	// unreadable says why the rules cannot read all of the object, or "". They
	// treat a value of an unexpected Go type as absent, so a []string of
	// capabilities, say, would hide every capability.
	unreadable string
}

func (w *walk) value(v any, depth int) error {
	if w.steps++; w.steps > maxObjectValues {
		return errValues
	}
	if depth > maxDepth {
		return errDepth
	}
	if w.steps%4096 == 0 && w.ctx.Err() != nil {
		return w.ctx.Err()
	}
	switch x := v.(type) {
	case nil, string, bool, int, int64, uint64, float64, time.Time: // YAML decodes dates to time.Time
	case map[string]any:
		for _, e := range x {
			if err := w.value(e, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, e := range x {
			if err := w.value(e, depth+1); err != nil {
				return err
			}
		}
	case map[any]any:
		w.unreadable = "holds a map with a key that is not a string"
	default:
		w.unreadable = fmt.Sprintf("holds a value of Go type %T, which JSON does not decode to", v)
	}
	return nil
}

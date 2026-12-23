// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"cmp"
	"context"
	"errors"
	"fmt"

	"gopkg.in/yaml.v3"

	"github.com/gustcol/gpuwarden/pkg/kubeyaml"
	"github.com/gustcol/gpuwarden/pkg/model"
)

// ErrLimit is returned when the input is larger than a Budget allows.
var ErrLimit = errors.New("input is over the limit")

// Budget bounds what one scan may read, over all of its files and manifests.
// A zero field is no limit, so the zero Budget reads everything. It keeps
// count, so use a new one for each scan.
type Budget struct {
	MaxBytes   int64 // of YAML or JSON text
	MaxObjects int
	// MaxValues bounds the decoded maps, lists and scalars. A few YAML aliases
	// can repeat one value many times, so the text size alone bounds little.
	MaxValues int
	// MaxKeys bounds the keys of one map. A document with a larger one is not
	// read, like one that does not parse.
	MaxKeys int
	// Check, when set, sees the resources of every file ScanDir reads and
	// returns the ones to keep.
	Check func(file string, res []model.Resource) []model.Resource

	// Documents counts, over everything decoded so far, the documents that were
	// not empty.
	Documents int

	bytes   int64
	objects int
	values  int
}

func (b *Budget) tooManyBytes() error {
	return fmt.Errorf("%w: more than %d bytes", ErrLimit, b.MaxBytes)
}

// Decode parses one or more YAML or JSON documents and flattens List objects.
// Documents and values are the ones kubectl would send, see pkg/kubeyaml.
func (b *Budget) Decode(ctx context.Context, data []byte) ([]model.Resource, error) {
	out, err := b.decode(ctx, data)
	return out.resources, err
}

func (b *Budget) decode(ctx context.Context, data []byte) (flat, error) {
	if b.bytes += int64(len(data)); b.MaxBytes > 0 && b.bytes > b.MaxBytes {
		return flat{}, b.tooManyBytes()
	}
	var out flat
	err := kubeyaml.Read(ctx, data, func(doc *yaml.Node, linesBefore int) error {
		return b.checkTree(ctx, doc, linesBefore)
	}, func(doc map[string]any, at kubeyaml.Place) error {
		b.Documents++
		return b.flatten(ctx, doc, at, 0, &out)
	})
	if ctxErr := ctx.Err(); ctxErr != nil {
		return flat{}, ctxErr
	}
	if err != nil {
		return flat{}, err
	}
	return out, nil
}

// Manifest decodes one manifest. What cannot be used is returned as skipped
// under the given name: the whole text when it does not parse (parsed is
// false), or single objects that are not readable Kubernetes resources. The
// error is only for a reached limit or the end of ctx.
func (b *Budget) Manifest(ctx context.Context, name string, data []byte) (res []model.Resource, skipped []SkippedInput, parsed bool, err error) {
	m, err := b.manifest(ctx, name, data, false)
	return m.resources, m.skipped, m.parsed, err
}

// contents is what one manifest holds.
type contents struct {
	flat    // the readable objects
	skipped []SkippedInput
	ignored bool // a document that is no Kubernetes object was left out
	parsed  bool
}

// manifest is Manifest that, for a file of a directory, leaves out documents
// that are no Kubernetes objects and says so in ignored.
func (b *Budget) manifest(ctx context.Context, name string, data []byte, inDir bool) (contents, error) {
	all, err := b.decode(ctx, data)
	unread := func(reason string) (contents, error) {
		return contents{skipped: []SkippedInput{{Path: name, Reason: reason}}}, nil
	}
	switch {
	case errors.Is(err, ErrLimit), ctx.Err() != nil:
		return contents{}, cmp.Or(ctx.Err(), err)
	case errors.Is(err, errKeys):
		return unread(fmt.Sprintf("holds a map with more than %d keys (%s)", b.MaxKeys, parseLocation(err)))
	case kubeyaml.IsPatch(err):
		return unread("was not checked (" + parseLocation(err) + ")")
	case err != nil:
		return unread("is not valid YAML or JSON (" + parseLocation(err) + ")")
	}
	out := readable(name, all, inDir)
	out.parsed = true
	return out, nil
}

// Object takes one object that is already decoded and opens it when it is a
// List. It shares the maps with obj and never writes to them.
func (b *Budget) Object(ctx context.Context, name string, obj map[string]any) ([]model.Resource, []SkippedInput, error) {
	var all flat
	if err := b.flatten(ctx, obj, kubeyaml.Place{}, 0, &all); err != nil {
		return nil, nil, err
	}
	out := readable(name, all, false)
	return out.resources, out.skipped, nil
}

func (b *Budget) addObject() error {
	if b.objects++; b.MaxObjects > 0 && b.objects > b.MaxObjects {
		return fmt.Errorf("%w: more than %d objects", ErrLimit, b.MaxObjects)
	}
	return nil
}

// readable separates the objects the rules can read from those they cannot. In
// a directory, documents that are no objects are only noted.
func readable(name string, all flat, inDir bool) contents {
	var out contents
	for i, r := range all.resources {
		if inDir && kubeyaml.NotAnObject(name, r) {
			out.ignored = true
			continue
		}
		if why := model.Malformed(r); why != "" {
			out.skipped = append(out.skipped, SkippedInput{Path: name,
				Reason: fmt.Sprintf("object %d is not a readable Kubernetes resource (%s) and was not checked", i+1, why)})
			continue
		}
		out.add(r, all.lines[i])
	}
	return out
}

// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"context"
	"fmt"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// Workloads reads the pods and Jobs of a cluster, or of the namespaces given,
// with get and list only. keep is applied to every page as it arrives, so what
// it drops is never held for the whole list and never leaves this function.
//
// problems says, in fixed words, what could not be read. The error is set when
// nothing could be read at all.
func Workloads(o Options, namespaces []string, keep func(map[string]any) map[string]any) (items []model.Resource, problems []string, err error) {
	o.defaults()
	ctx := context.Background()
	o.paging, _ = o.canPage(ctx)
	if len(namespaces) == 0 {
		namespaces = []string{""}
	}
	other := false
	trim := func(res []model.Resource) []model.Resource {
		out := make([]model.Resource, 0, len(res))
		for _, r := range res {
			if k := r.Kind(); k != "Pod" && k != "Job" {
				other = true
				continue
			}
			out = append(out, keep(r))
		}
		return out
	}
	read, failed := 0, map[string]bool{}
	for _, ns := range namespaces {
		scoped := o
		scoped.Namespace = ns
		for _, k := range namespacedKinds {
			if k.kind != "Pod" && k.kind != "Job" {
				continue
			}
			res, msg, err := scoped.list(ctx, k, trim)
			if err != nil {
				fmt.Fprintf(o.Warn, "warning: %s could not be read: %s\n", k.arg, logLine(msg))
				failed[k.arg+" could not be read"] = true
				continue
			}
			read++
			items = append(items, res...)
		}
	}
	for _, p := range []string{"pods could not be read", "jobs could not be read"} {
		if failed[p] {
			problems = append(problems, p)
		}
	}
	if other {
		problems = append(problems, "the answer held something that is not a pod or a Job")
	}
	if read == 0 {
		return nil, problems, fmt.Errorf("neither pods nor jobs could be read")
	}
	return items, problems, nil
}

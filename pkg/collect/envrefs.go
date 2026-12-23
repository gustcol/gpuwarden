// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// deviceRefs lists, per ConfigMap (namespace and name), the keys that a
// container of the workloads can take NVIDIA_VISIBLE_DEVICES from.
func deviceRefs(workloads []model.Resource) map[[2]string]map[string]bool {
	out := map[[2]string]map[string]bool{}
	for _, r := range workloads {
		spec, ok := model.PodSpec(r)
		if !ok {
			continue
		}
		add := func(name, key string) {
			id := [2]string{r.Namespace(), name}
			if out[id] == nil {
				out[id] = map[string]bool{}
			}
			out[id][key] = true
		}
		for _, c := range model.Containers(spec) {
			for _, e := range model.Slice(c, "env") {
				if model.Str(e, "name") == model.VisibleDevicesEnv {
					if name := model.Str(e, "valueFrom", "configMapKeyRef", "name"); name != "" {
						add(name, model.Str(e, "valueFrom", "configMapKeyRef", "key"))
					}
				}
			}
			for _, src := range model.Slice(c, "envFrom") {
				key, ok := strings.CutPrefix(model.VisibleDevicesEnv, model.Str(src, "prefix"))
				if name := model.Str(src, "configMapRef", "name"); ok && key != "" && name != "" {
					add(name, key)
				}
			}
		}
	}
	return out
}

// verdicts is what is kept of such a ConfigMap: for each of the keys it has,
// "all" or "none". None of its content stays.
func verdicts(cm model.Resource, keys map[string]bool) model.Resource {
	data := map[string]any{}
	for k, v := range model.Map(cm, "data") {
		if s, ok := v.(string); ok && (keys == nil || keys[k]) {
			data[k] = "none"
			if model.VisibleDevicesGPU(s) {
				data[k] = "all"
			}
		}
	}
	return model.Resource{"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]any{"name": cm.Name(), "namespace": cm.Namespace()}, "data": data}
}

// pending marks, during one directory scan, a ConfigMap that no other filter
// keeps. No manifest can produce a value of this type.
type pending struct{}

const pendingKey = "pending"

func pendingVerdicts(cm model.Resource) model.Resource {
	r := verdicts(cm, nil)
	r[pendingKey] = pending{}
	return r
}

// settleVerdicts drops the pending ConfigMaps no workload refers to and cuts
// the others down to the keys referred to.
func settleVerdicts(out *DirResult) {
	refs := deviceRefs(out.Resources)
	kept, origins := out.Resources[:0], out.Origins[:0]
	for i, r := range out.Resources {
		if _, ok := r[pendingKey].(pending); ok {
			keys, used := refs[[2]string{r.Namespace(), r.Name()}]
			if !used {
				continue
			}
			r = verdicts(r, keys)
		}
		kept = append(kept, r)
		if i < len(out.Origins) {
			origins = append(origins, out.Origins[i])
		}
	}
	out.Resources, out.Origins = kept, origins
}

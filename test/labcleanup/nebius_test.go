// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package labcleanup

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// A stand-in that keeps namespaces. $ZZ/ns/NAME holds the annotations of one,
// $ZZ/agent is an installed agent and $ZZ/blind fails every namespace lookup.
const nsKubectl = `#!/usr/bin/env bash
echo "kubectl $*" >>"$ZZ/calls"
words=" $* "
name_after() { local w="${words#* $1 }"; echo "${w%% *}"; }
mark() { sed -n "s|^$1=||p" "$ZZ/ns/$2"; }
case "$words" in
*" config get-contexts "*) echo lab ;;
*" config current-context "*) echo lab ;;
*" get namespace "*)
  [ ! -f "$ZZ/blind" ] || { echo "connection refused" >&2; exit 1; }
  n="$(name_after namespace)"
  [ -f "$ZZ/ns/$n" ] || exit 0
  case "$words" in
  *".metadata.name}:"*) echo "$n:$(mark gpuwarden-lab/created-by "$n")" ;;
  *annotations.gpuwarden-lab/agent*) mark gpuwarden-lab/agent "$n" ;;
  *annotations.gpuwarden-lab/created-by*) mark gpuwarden-lab/created-by "$n" ;;
  *) echo "namespace/$n" ;;
  esac ;;
*" create -f - "*)
  body="$(cat)"
  n="$(sed 's/.*"name":"\([^"]*\)".*/\1/' <<<"$body")"
  [ ! -f "$ZZ/ns/$n" ] || { echo "already exists" >&2; exit 1; }
  sed -n 's|.*"gpuwarden-lab/created-by":"\([^"]*\)".*|gpuwarden-lab/created-by=\1|p' <<<"$body" >"$ZZ/ns/$n" ;;
*" annotate namespace "*)
  n="$(name_after namespace)"; kv="$(name_after "$n")"
  case "$kv" in *=*) echo "$kv" >>"$ZZ/ns/$n" ;; *-) sed -i.bak "\|^${kv%-}=|d" "$ZZ/ns/$n" ;; esac ;;
*" delete namespace "*)
  for n in ${words#* delete namespace }; do case "$n" in -*) ;; *) rm -f "$ZZ/ns/$n" ;; esac; done ;;
*" delete clusterrole,clusterrolebinding gpuwarden-agent "*) rm -f "$ZZ/agent" ;;
*" get clusterrole,clusterrolebinding gpuwarden-agent "*)
  [ ! -f "$ZZ/agent" ] || echo clusterrole.rbac.authorization.k8s.io/gpuwarden-agent ;;
*" get pod gpw-gpu-load "*) [ ! -f "$ZZ/theirpod" ] || echo "gpw-gpu-load:" ;;
*" get nodes -o json "*) echo '{"items":[{"status":{"allocatable":{"nvidia.com/gpu":"1"}}}]}' ;;
*" rollout status "*) exit 1 ;;
esac
`

const made = "gpuwarden-lab/created-by=run-tests\n"

func newNebius(t *testing.T, ns map[string]string, marks ...string) lab {
	t.Helper()
	if _, err := exec.LookPath("make"); err != nil {
		t.Fatal("no make")
	}
	l := newLab(t, nil)
	l.write(t, "bin/kubectl", nsKubectl)
	// The steps tested here only count GPUs with jq.
	l.write(t, "bin/jq", "#!/bin/sh\necho 1\n")
	l.write(t, "ns/.keep", "")
	for name, body := range ns {
		l.write(t, "ns/"+name, body)
	}
	for _, m := range marks {
		l.write(t, m, "")
	}
	// A copy, so that no .env.local or state of a real lab is read.
	l.copy(t, "lab/nebius/run-tests.sh", "lab/nebius/lib.sh", "lab/nebius/config.env", "lab/e2-tenants.yaml",
		"lab/e4-broken.yaml", "deploy/agent/00-namespace.yaml", "deploy/agent/01-serviceaccount.yaml",
		"deploy/agent/02-rbac.yaml", "deploy/agent/03-daemonset.yaml")
	l.write(t, "state/kubeconfig", "x\n")
	return l
}

func (l lab) has(name string) bool {
	_, err := os.Stat(l.path("ns/" + name))
	return err == nil
}

func nebius(t *testing.T, l lab, step string) (string, string) {
	t.Helper()
	env := []string{
		"NEB_STATE_DIR=" + l.path("state"), "NEB_RESULTS_ROOT=" + l.path("results"), "NEB_GPUWARDEN=/bin/true",
		"KUBECONFIG=" + l.path("state/kubeconfig"), "AGENT_IMAGE=example.com/agent:1",
	}
	calls, out, _ := l.bash(t, env, l.path("repo/lab/nebius/run-tests.sh"), "--only", step)
	return calls, out
}

func TestNebius(t *testing.T) {
	t.Run("T6 after a failed lookup", func(t *testing.T) {
		calls, out := nebius(t, newNebius(t, map[string]string{"gpuwarden-system": ""}, "blind"), "T6")
		check(t, calls, out, nil, []string{"T6-agent-manifests", "annotate"})
	})
	t.Run("T6 where an agent is installed", func(t *testing.T) {
		calls, out := nebius(t, newNebius(t, map[string]string{"gpuwarden-system": ""}, "agent"), "T6")
		check(t, calls, out, nil, []string{"T6-agent-manifests", "annotate"})
		if !strings.Contains(out, "installed already") {
			t.Error(out)
		}
	})
	t.Run("T6 with a load pod of somebody else", func(t *testing.T) {
		calls, out := nebius(t, newNebius(t, nil, "theirpod"), "T6")
		check(t, calls, out, nil, []string{"delete pod gpw-gpu-load"})
	})
	t.Run("T6 then T7, namespace of its own", func(t *testing.T) {
		l := newNebius(t, nil)
		nebius(t, l, "T6") // cut off at the rollout
		calls, out := nebius(t, l, "T7")
		check(t, calls, out, []string{"delete -f .*03-daemonset.yaml"}, nil)
		if l.has("gpuwarden-system") {
			t.Error("its own namespace is left", out)
		}
	})
	t.Run("T6 then T7, namespace that was there", func(t *testing.T) {
		l := newNebius(t, map[string]string{"gpuwarden-system": ""})
		nebius(t, l, "T6")
		calls, out := nebius(t, l, "T7")
		check(t, calls, out, []string{"delete -f .*03-daemonset.yaml"}, []string{"delete namespace gpuwarden-system"})
	})
	t.Run("T7 where this script made nothing", func(t *testing.T) {
		l := newNebius(t, map[string]string{"gpuwarden-system": "", "gpuwarden-e4": ""}, "agent", "theirpod")
		calls, out := nebius(t, l, "T7")
		check(t, calls, out, nil, []string{"delete -f", "delete namespace", "delete pod gpw-gpu-load"})
		if !strings.Contains(out, "kubectl delete namespace gpuwarden-e4") {
			t.Error("no command:", out)
		}
	})
	t.Run("T7 after a failed lookup", func(t *testing.T) {
		l := newNebius(t, map[string]string{"gpuwarden-system": made, "gpuwarden-e4": made}, "blind")
		calls, out := nebius(t, l, "T7")
		check(t, calls, out, nil, []string{"delete -f", "delete namespace"})
	})
	t.Run("T7 of its own namespaces", func(t *testing.T) {
		l := newNebius(t, map[string]string{"gpuwarden-system": made + "gpuwarden-lab/agent=run-tests\n", "gpuwarden-e4": made})
		_, out := nebius(t, l, "T7")
		if l.has("gpuwarden-system") || l.has("gpuwarden-e4") {
			t.Error("left:", out)
		}
	})
}

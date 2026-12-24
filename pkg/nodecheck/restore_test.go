// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package nodecheck

import (
	"strings"
	"testing"
)

const restoreOn = "version = 3\n[plugins.'io.containerd.cri.v1.runtime']\n  enable_experimental_restore_via_create = true\n"

func TestCheckpointRestore(t *testing.T) {
	const rt = "[plugins.'io.containerd.cri.v1.runtime']\nenable_experimental_restore_via_create = "
	const old = "[plugins.'io.containerd.grpc.v1.cri']\nenable_experimental_restore_via_create = "
	const main = "etc/containerd/config.toml"
	for name, c := range map[string]struct {
		files map[string]string
		state State
	}{
		"no containerd":      {nil, NotApplicable},
		"default":            {map[string]string{main: "version = 3\n"}, NotApplicable},
		"empty file":         {map[string]string{main: ""}, NotApplicable},
		"off":                {map[string]string{main: strings.Replace(restoreOn, "true", "false", 1)}, NotApplicable},
		"on":                 {map[string]string{main: restoreOn}, Warning},
		"on, version 2":      {map[string]string{main: "version = 2\n[plugins.\"io.containerd.grpc.v1.cri\"]\n  enable_experimental_restore_via_create = true\n"}, Warning},
		"old key loses":      {map[string]string{main: "[plugins.'io.containerd.grpc.v1.cri']\nenable_experimental_restore_via_create = true\n[plugins.'io.containerd.cri.v1.runtime']\nenable_experimental_restore_via_create = false\n"}, NotApplicable},
		"later old key wins": {map[string]string{main: "version = 3\nimports = ['b.toml']\n" + rt + "false\n", "etc/containerd/b.toml": "version = 2\n" + old + "true\n"}, Warning},
		"later new key wins": {map[string]string{main: "version = 2\nimports = ['b.toml']\n" + old + "true\n", "etc/containerd/b.toml": "version = 2\n" + rt + "false\n"}, NotApplicable},
		"later old off":      {map[string]string{main: "version = 2\nimports = ['b.toml']\n" + rt + "true\n", "etc/containerd/b.toml": "version = 2\n" + old + "false\n"}, NotApplicable},
		// containerd 2.2 does not read the old key of a version 3 file.
		"version 3 old off": {map[string]string{main: "version = 3\nimports = ['b.toml']\n" + rt + "true\n", "etc/containerd/b.toml": "version = 3\n" + old + "false\n"}, Warning},
		"version 4 old key": {map[string]string{main: "version = 4\n" + old + "true\n"}, NotApplicable},
		"criu off":          {map[string]string{main: restoreOn + "  enable_criu = false\n"}, NotApplicable},
		"k3s":               {map[string]string{"var/lib/rancher/k3s/agent/etc/containerd/config.toml": restoreOn}, Warning},
		"rke2":              {map[string]string{"var/lib/rancher/rke2/agent/etc/containerd/config.toml": restoreOn}, Warning},
		"glob import":       {map[string]string{main: "imports = ['/etc/containerd/conf.d/*.toml']\n", "etc/containerd/conf.d/99.toml": restoreOn}, Warning},
		"relative":          {map[string]string{main: "imports = ['x.toml']\n", "etc/containerd/x.toml": restoreOn}, Warning},
		"import loop":       {map[string]string{main: "imports = ['config.toml']\n"}, NotApplicable},
		"lost import":       {map[string]string{main: "imports = ['/etc/containerd/gone.toml']\n"}, Unknown},
		"glob folder":       {map[string]string{main: "imports = ['/etc/*/x.toml']\n"}, Unknown},
		"bad imports":       {map[string]string{main: "imports = 'x'\n"}, Unknown},
		"not TOML":          {map[string]string{main: "[[["}, Unknown},
		"not a bool":        {map[string]string{main: strings.Replace(restoreOn, "true", "'yes'", 1)}, Unknown},
		"on beats bad":      {map[string]string{main: restoreOn, "var/lib/rancher/k3s/agent/etc/containerd/config.toml": "[[["}, Warning},
	} {
		n := newNode(t)
		for p, content := range c.files {
			n.file(p, content, 0o644)
		}
		r := result(t, Run(n.options()), "checkpoint-restore")
		if r.State != c.state {
			t.Errorf("%s: %s %q", name, r.State, r.Message)
		}
	}
	n := newNode(t)
	n.file(main, restoreOn, 0o666)
	want(t, Run(n.options()), "checkpoint-restore", Unknown)
}

// Restore through CreateContainer exists from containerd 2.1.0 to the releases
// before 2.4.0. The text must not include older or newer ones.
func TestCheckpointRestoreNamesTheAffectedReleases(t *testing.T) {
	n := newNode(t)
	n.file("etc/containerd/config.toml", "version = 3\n", 0o644)
	msg := result(t, Run(n.options()), "checkpoint-restore").Message
	if !strings.Contains(msg, "2.1.0 to 2.2.6") || strings.Contains(msg, "before 2.2.7") {
		t.Errorf("%q", msg)
	}
}

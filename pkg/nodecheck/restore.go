// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package nodecheck

import (
	"path"
	"slices"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/collect"
)

// Where containerd, k3s and RKE2 keep the main configuration.
var containerdConfigs = []string{
	"etc/containerd/config.toml",
	"var/lib/rancher/k3s/agent/etc/containerd/config.toml",
	"var/lib/rancher/rke2/agent/etc/containerd/config.toml",
}

const maxConfigFiles = 256

// restoreSettings are the two CRI settings that decide whether a container can
// be restored from a checkpoint image through CreateContainer. A key that no
// file sets is nil.
type restoreSettings struct{ viaCreate, criu, oldViaCreate, oldCRIU *bool }

// checkpointRestore reports enable_experimental_restore_via_create, which
// containerd 2.2.7 and 2.3.4 added and leave off:
// https://github.com/containerd/containerd/security/advisories/GHSA-p7v4-vr35-mj6f
// Releases without the setting restore whatever the file says, and this check
// cannot see the version, so it never reports OK.
func (h *host) checkpointRestore() Result {
	found, failed := false, ""
	for _, main := range containerdConfigs {
		var s restoreSettings
		err := h.readContainerd(main, &s)
		switch {
		case err == nil:
			found = true
		case missing(err):
		default:
			failed = main
			continue
		}
		// The key of the version 3 configuration wins over the older one.
		viaCreate, criu := s.viaCreate, s.criu
		if viaCreate == nil {
			viaCreate = s.oldViaCreate
		}
		if criu == nil {
			criu = s.oldCRIU
		}
		if viaCreate != nil && *viaCreate && (criu == nil || *criu) {
			return Result{State: Warning, Message: "/" + collect.Quoted(main) + " turns on restore from checkpoint images (enable_experimental_restore_via_create): " +
				"with CRIU installed, whoever can create pods can get root and skip the pod's security settings (CVE-2026-95837)"}
		}
	}
	switch {
	case failed != "":
		return unknown("/" + failed + ", or a file it imports, cannot be read or trusted")
	case !found:
		return Result{State: NotApplicable, Message: "no containerd configuration in the usual places"}
	}
	return Result{State: NotApplicable, Message: "restore from checkpoint images is not turned on in the configuration; " +
		"containerd before 2.2.7, and 2.3.0 to 2.3.3, restores them whatever it says"}
}

// importError is a file that the configuration names and that cannot be had.
// It must not pass for a node without containerd.
type importError struct{}

func (importError) Error() string { return "an imported file cannot be read" }

var errImport error = importError{}

// readContainerd reads a configuration and the files it imports, the later
// ones over the earlier ones, as containerd does.
func (h *host) readContainerd(main string, s *restoreSettings) error {
	pending := []string{main}
	seen := map[string]bool{}
	for len(pending) > 0 {
		file := pending[0]
		pending = pending[1:]
		if seen[file] {
			continue
		}
		seen[file] = true
		if len(seen) > maxConfigFiles {
			return errImport
		}
		data, info, err := h.read(file)
		if err == nil && info.Mode().Perm()&0o002 != 0 {
			err = errImport
		}
		var t tomlTable
		if err == nil {
			t, err = parseTOML(data)
		}
		if err != nil {
			if file == main {
				return err
			}
			return errImport
		}
		if err := s.add(t); err != nil {
			return err
		}
		more, err := h.imports(file, t["imports"])
		if err != nil {
			return errImport
		}
		pending = append(pending, more...)
	}
	return nil
}

func (s *restoreSettings) add(t tomlTable) error {
	plugins, _ := t["plugins"].(tomlTable)
	for _, p := range []struct {
		name            string
		viaCreate, criu **bool
	}{
		{"io.containerd.cri.v1.runtime", &s.viaCreate, &s.criu},
		{"io.containerd.grpc.v1.cri", &s.oldViaCreate, &s.oldCRIU},
	} {
		table, _ := plugins[p.name].(tomlTable)
		for key, into := range map[string]**bool{"enable_experimental_restore_via_create": p.viaCreate, "enable_criu": p.criu} {
			v, ok := table[key]
			if !ok {
				continue
			}
			b, ok := v.(bool)
			if !ok {
				return errImport
			}
			*into = &b
		}
	}
	return nil
}

// imports lists the files an "imports" value names, as paths below the root. A
// pattern may only stand in the file name.
func (h *host) imports(parent string, value any) ([]string, error) {
	if value == nil {
		return nil, nil
	}
	list, ok := value.([]any)
	if !ok {
		return nil, errImport
	}
	var out []string
	for _, v := range list {
		name, ok := v.(string)
		if !ok || name == "" {
			return nil, errImport
		}
		if !path.IsAbs(name) {
			name = path.Join("/", path.Dir(parent), name)
		}
		name = strings.TrimPrefix(path.Clean(name), "/")
		if !strings.ContainsAny(name, "*?[") {
			out = append(out, name)
			continue
		}
		dir, pattern := path.Split(name)
		if strings.ContainsAny(dir, "*?[") {
			return nil, errImport
		}
		names, err := h.names(dir)
		if missing(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		slices.Sort(names)
		for _, n := range names {
			ok, err := path.Match(pattern, n)
			if err != nil {
				return nil, err
			}
			if ok {
				out = append(out, dir+n)
			}
		}
	}
	return out, nil
}

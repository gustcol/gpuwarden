// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import "testing"

func TestIsRuntimeSocketPath(t *testing.T) {
	for p, want := range map[string]bool{
		"/run/docker.sock":                  true,
		"/run/containerd/containerd.sock":   true,
		"/var/run/crio/crio.sock":           true,
		"/run/podman/podman.sock":           true,
		"/var/run/podman/podman.sock":       true,
		"/run/podman":                       true,
		"/var/run/podman/":                  true,
		"/run/user/1000/podman/podman.sock": true,
		"/run/user/1000/podman":             true,
		"/var/run/user/1000/podman/":        true,
		"/run/user/1000/other/../podman":    true,
		"/run/user/1000":                    true,
		"/var/run/user/":                    true,
		"/srv/engine/podman.sock":           true,
		"/run/users":                        false,
		"/run/user/1000/podman-desktop":     false,
		"/run/user/1000/bus":                false,
		"/run/podman-exporter":              false,
		"/srv/podman":                       false,
		"/srv/podman.sock.d":                false,
		"/home/team-a/run/user/1000/podman": false,
	} {
		if got := isRuntimeSocketPath(p); got != want {
			t.Errorf("isRuntimeSocketPath(%q) = %v, want %v", p, got, want)
		}
	}
}

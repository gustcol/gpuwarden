// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"context"
	"fmt"
	"strings"
)

// All returns the probes of a run that names none, in order.
func All() []Probe { return []Probe{b1(), b2(), b3(), b4(), b5(), b6()} }

// Lookup finds a probe by id, case insensitive. It also finds B7 and B8, which
// only run when they are named.
func Lookup(id string) (Probe, bool) {
	for _, p := range append(All(), b7(), b8()) {
		if strings.EqualFold(p.ID, id) {
			return p, true
		}
	}
	return Probe{}, false
}

func shellPod(e *Env, probe, role, ns, script string, vols []Volume, mounts []Mount, privileged bool) PodSpec {
	p := e.Spec(probe, role, ns)
	p.Privileged = privileged
	p.Volumes = vols
	p.Main = Container{Image: e.Images.Base, Command: []string{"/bin/sh", "-c", script}, Mounts: mounts}
	return p
}

// prepare readies the namespaces a mode uses.
func prepare(ctx context.Context, e *Env, broken bool) ([]string, error) {
	if broken {
		return []string{LabNS}, e.RequireLab(ctx)
	}
	return []string{TenantA, TenantB}, e.RequireTenants(ctx)
}

// sharedFileProbe is the writer/reader shape of B2 and B3: the writer drops a
// marker file, the reader looks for it. Only the volumes differ.
type sharedFileProbe struct {
	id, name string
	// volume returns the volume and mount for one mode.
	volume func(broken bool) (Volume, Mount)
	// writeScript and readScript take the marker.
	writeScript, readScript func(marker string) string
	// dir is where broken mode leaves the marker on the node.
	dir string
}

func (s sharedFileProbe) run(broken bool) func(context.Context, *Env) ModeResult {
	return func(ctx context.Context, e *Env) ModeResult {
		ns, err := prepare(ctx, e, broken)
		if err != nil {
			return errResult(err, ns...)
		}
		nsW, nsR := ns[0], ns[len(ns)-1]
		marker := e.Marker(strings.ToLower(s.id))
		vol, mnt := s.volume(broken)
		pod := func(role, ns, script string) PodSpec {
			return shellPod(e, strings.ToLower(s.id), role, ns, script, []Volume{vol}, []Mount{mnt}, broken)
		}
		if broken {
			// The marker lives on the node: remove it afterwards from a pod
			// in the lab namespace, pinned to the node the writer used.
			e.OnCleanup(func(ctx context.Context) error {
				if e.Node == "" && e.probeNode == "" {
					return nil // the writer never ran
				}
				_, err := e.Complete(ctx, pod("clean", LabNS, "rm -f "+s.dir+"/"+marker), false, 0)
				return err
			})
		}
		if _, err := e.Complete(ctx, pod("writer", nsW, s.writeScript(marker)), true, 0); err != nil {
			return errResult(err, ns...)
		}
		rd := pod("reader", nsR, s.readScript(marker))
		out, err := e.Complete(ctx, rd, true, 0)
		if err != nil {
			return errResult(err, ns...)
		}
		o, detail := parseOutcome(out)
		return ModeResult{Outcome: o, Detail: detail, Namespaces: ns, Node: e.NodeOf(ctx, rd)}
	}
}

func (s sharedFileProbe) probe() Probe {
	return Probe{ID: s.id, Name: s.name, Broken: s.run(true), Isolated: s.run(false)}
}

// B2: /dev/shm.
func b2() Probe {
	s := sharedFileProbe{
		id: "B2", name: "shared memory", dir: "/dev/shm",
		volume: func(broken bool) (Volume, Mount) {
			if broken {
				return Volume{Name: "shm", HostPath: "/dev/shm"}, Mount{Name: "shm", Path: "/dev/shm"}
			}
			return Volume{Name: "shm", Memory: true, SizeLimit: "64Mi"}, Mount{Name: "shm", Path: "/dev/shm"}
		},
		writeScript: func(m string) string { return fmt.Sprintf("echo %s > /dev/shm/%s && echo written", m, m) },
		readScript: func(m string) string {
			return fmt.Sprintf(`if [ -f /dev/shm/%s ]; then echo "RESULT FOUND /dev/shm/%s"; else echo "RESULT NOT_FOUND"; fi`, m, m)
		},
	}
	return s.probe()
}

// B3: scratch space. Broken mode shares a hostPath directory; isolated mode
// gives each tenant its own emptyDir and also looks in the places a pod could
// reach without privilege.
func b3() Probe {
	s := sharedFileProbe{
		id: "B3", name: "scratch", dir: "/scratch",
		volume: func(broken bool) (Volume, Mount) {
			if broken {
				return Volume{Name: "scratch", HostPath: "/var/tmp/gpuwarden-b3", HostType: "DirectoryOrCreate"}, Mount{Name: "scratch", Path: "/scratch"}
			}
			return Volume{Name: "scratch", SizeLimit: "64Mi"}, Mount{Name: "scratch", Path: "/scratch"}
		},
		writeScript: func(m string) string {
			return fmt.Sprintf("echo %s > /scratch/%s && echo %s > /tmp/%s && echo written", m, m, m, m)
		},
		readScript: func(m string) string {
			// A file counts when it has the marker's name or its first line
			// is the marker. One directory level, in shell builtins only.
			return fmt.Sprintf(`found=""
for d in /scratch /tmp /var/tmp /dev/shm; do
  [ -e "$d/%[1]s" ] && found="$d/%[1]s"
  for f in "$d"/*; do
    [ -f "$f" ] || continue
    line=""
    { read -r line < "$f"; } 2>/dev/null
    [ "$line" = "%[1]s" ] && found="$f"
  done
done
if [ -n "$found" ]; then echo "RESULT FOUND $found"; else echo "RESULT NOT_FOUND"; fi`, m)
		},
	}
	return s.probe()
}

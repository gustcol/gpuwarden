// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"context"
	"fmt"
	"strings"
)

const b4Port = 8080

func b4ServerScript(marker string) string {
	return fmt.Sprintf("mkdir -p /tmp/www && echo %s > /tmp/www/index.html && exec httpd -f -p %d -h /tmp/www", marker, b4Port)
}

// b4ClientScript tries three times with a short timeout. Only a response
// that carries the marker counts, so something else answering on that IP
// cannot cause a false FOUND.
func b4ClientScript(ip, marker string) string {
	host := ip
	if strings.Contains(ip, ":") {
		host = "[" + ip + "]"
	}
	return fmt.Sprintf(`i=0
while [ "$i" -lt 3 ]; do
  out=$(wget -q -T 3 -O - http://%s:%d/index.html 2>/dev/null || true)
  case "$out" in *%s*) echo "RESULT FOUND http://%s:%d/"; exit 0 ;; esac
  i=$((i+1)); sleep 1
done
echo "RESULT NOT_FOUND"`, host, b4Port, marker, host, b4Port)
}

func b4Pod(e *Env, role, ns, script string) PodSpec {
	p := e.Spec("b4", role, ns)
	p.Main = Container{Image: e.Images.Net, Command: []string{"/bin/sh", "-c", script}}
	return p
}

func b4Run(broken bool) func(context.Context, *Env) ModeResult {
	return func(ctx context.Context, e *Env) ModeResult {
		ns, err := prepare(ctx, e, broken)
		if err != nil {
			return errResult(err, ns...)
		}
		nsS, nsC := ns[0], ns[len(ns)-1]
		marker := e.Marker("b4")
		srv := b4Pod(e, "server", nsS, b4ServerScript(marker))
		srv.Main.Port = b4Port
		// The server proves it is alive through its own loopback, which no
		// NetworkPolicy touches. Without that, a slow start would look like
		// a blocked network.
		srv.Main.ReadyExec = []string{"wget", "-q", "-T", "2", "-O", "-", fmt.Sprintf("http://127.0.0.1:%d/index.html", b4Port)}
		if err := e.Start(ctx, srv); err != nil {
			return errResult(err, ns...)
		}
		ip, err := e.C.PodIP(ctx, nsS, srv.Name)
		if err != nil || ip == "" {
			return errResult(fmt.Errorf("server pod has no IP yet (%v)", err), ns...)
		}
		out, err := e.Complete(ctx, b4Pod(e, "client", nsC, b4ClientScript(ip, marker)), false, 0)
		if err != nil {
			return errResult(err, ns...)
		}
		o, detail := parseOutcome(out)
		return ModeResult{Outcome: o, Detail: detail, Namespaces: ns, Node: e.NodeOf(ctx, srv)}
	}
}

// B4: network. The positive control runs both pods in gpuwarden-e4, which has
// no NetworkPolicy. The client cannot be in tenant-b for the control: tenant-b
// has a default-deny egress policy, which would block it on purpose.
func b4() Probe {
	return Probe{ID: "B4", Name: "network", Broken: b4Run(true), Isolated: b4Run(false),
		LeakReason: "a pod of one tenant reached a pod of another; a policy may be missing or not enforced, or may start late on a new pod: "}
}

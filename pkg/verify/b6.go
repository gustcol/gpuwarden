// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

const (
	b6Port = 9400
	// b6MaxTargets limits the exporter pods one run tries.
	b6MaxTargets = 16
)

// The labels the GPU Operator and the standalone chart put on dcgm-exporter.
var b6Selectors = []string{"app=nvidia-dcgm-exporter", "app.kubernetes.io/name=dcgm-exporter"}

var hostNameRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)

// CheckMetricsTarget accepts host:port. The address goes into a shell script,
// so nothing else may be in it.
func CheckMetricsTarget(target string) error {
	host, port, err := net.SplitHostPort(target)
	n, perr := strconv.Atoi(port)
	if err != nil || perr != nil || n < 1 || n > 65535 || net.ParseIP(host) == nil && !hostNameRE.MatchString(host) {
		return fmt.Errorf("invalid metrics target %q: expected host:port", target)
	}
	return nil
}

// b6Stub serves what an exporter would, with the labels of a made-up tenant.
func b6Stub(marker string) string {
	return fmt.Sprintf(`mkdir -p /tmp/www && printf '%%s\n' '# TYPE DCGM_FI_DEV_GPU_UTIL gauge' 'DCGM_FI_DEV_GPU_UTIL{gpu="0",namespace="gpuwarden-stub",pod="%s"} 1' > /tmp/www/metrics && exec httpd -f -p %d -h /tmp/www`, marker, b6Port)
}

// b6Read reduces what wget saw to one word or two. It keeps and prints no part
// of the body: only whether there were metrics, and whether one of them named
// a namespace other than the client's own.
const b6Read = `
/^  HTTP\/[0-9.]+ [0-9]+/ { code = $2 }
/server returned error: HTTP\/[0-9.]+ [0-9]+/ { sub(/^.*server returned error: HTTP\/[0-9.]+ /, ""); code = $1 }
/bad address|unable to resolve/ { name = 1 }
/^# TYPE [A-Za-z_:][A-Za-z0-9_:]* (gauge|counter|histogram|summary|untyped)/ { metrics = 1 }
/^[A-Za-z_:][A-Za-z0-9_:]*[{]/ {
  line = tolower($0)
  while (match(line, /[{,](namespace|kube_namespace|pod_namespace|exported_namespace)="[^"]+"/)) {
    value = substr(line, RSTART, RLENGTH - 1)
    sub(/^[^"]*"/, "", value)
    if (value != own) other = 1
    line = substr(line, RSTART + RLENGTH)
  }
}
END {
  if (metrics && code == 200) print (other ? "OTHER" : "OWN")
  else if (code != "") print "STATUS " code
  else if (name) print "NAME"
  else print "NONE"
}`

// b6ClientScript fetches /metrics from each target and prints one RESULT line.
// When no target answers, it fetches the stub: a client that cannot send
// anything says nothing about the exporter.
func b6ClientScript(targets []string, control string) string {
	return fmt.Sprintf(`look() {
  wget -S -T 3 -O - "http://$1/metrics" 2>&1 | awk -v own=%s '%s'
}
password= odd= name=
for t in %s; do
  r=$(look "$t")
  case "$r" in
  OTHER) echo "RESULT FOUND http://$t/metrics, pod labels of other namespaces are visible"; exit 0 ;;
  OWN) own="$t" ;;
  "STATUS 401"|"STATUS 403") password=1 ;;
  "STATUS 200") odd="$t answered with something that is not metrics" ;;
  STATUS*) odd="$t answered status ${r#STATUS }, which may be TLS or another server" ;;
  NAME) name="$t does not resolve from a tenant pod" ;;
  esac
done
if [ -n "$own" ]; then echo "RESULT FOUND http://$own/metrics, no pod labels of other namespaces are in it right now"; exit 0; fi
if [ -n "$odd" ]; then echo "RESULT ERROR $odd"; exit 0; fi
if [ -n "$name" ]; then echo "RESULT ERROR $name"; exit 0; fi
if [ -n "$password" ]; then echo "RESULT NOT_FOUND the exporter asks for a password"; exit 0; fi
i=0
while [ "$i" -lt 3 ]; do
  case "$(look '%s')" in OTHER|OWN) echo "RESULT NOT_FOUND no answer from the exporter, and the stub in %s answered"; exit 0 ;; esac
  i=$((i+1)); sleep 1
done
echo "RESULT ERROR no answer from the exporter or from the stub in %s: the client's own egress may be closed, so nothing is learned about the exporter"`,
		TenantB, b6Read, "'"+strings.Join(targets, "' '")+"'", control, LabNS, LabNS)
}

// ExporterTargets finds the ready dcgm-exporter pods by their usual labels, in
// any namespace. It only reads. total counts all of them; at most
// b6MaxTargets are returned, taken from the namespaces in turn.
func (c *Cluster) ExporterTargets(ctx context.Context) (targets []string, total int, err error) {
	byNS := map[string]map[string]string{}
	for _, selector := range b6Selectors {
		out, err := c.run(ctx, nil, "get", "pods", "-A", "-l", selector, "-o", "json")
		if err != nil {
			return nil, 0, err
		}
		var list struct {
			Items []struct {
				Metadata struct{ Namespace, Name string }
				Spec     struct {
					Containers []struct {
						Image string
						Ports []struct{ ContainerPort int }
					}
				}
				Status struct {
					Phase, PodIP string
					Conditions   []struct{ Type, Status string }
				}
			}
		}
		if err := json.Unmarshal([]byte(out), &list); err != nil {
			return nil, 0, fmt.Errorf("cannot parse the pod list: %w", err)
		}
		for _, p := range list.Items {
			ready := slices.ContainsFunc(p.Status.Conditions, func(c struct{ Type, Status string }) bool {
				return c.Type == "Ready" && c.Status == "True"
			})
			if p.Status.Phase != "Running" || !ready || net.ParseIP(p.Status.PodIP) == nil {
				continue
			}
			port := b6Port
			for _, ctr := range p.Spec.Containers {
				image, _, _ := strings.Cut(path.Base(ctr.Image), "@")
				image, _, _ = strings.Cut(image, ":")
				if image == "dcgm-exporter" && len(ctr.Ports) > 0 && ctr.Ports[0].ContainerPort > 0 && ctr.Ports[0].ContainerPort < 65536 {
					port = ctr.Ports[0].ContainerPort
				}
			}
			ns := p.Metadata.Namespace
			if byNS[ns] == nil {
				byNS[ns] = map[string]string{}
			}
			byNS[ns][p.Metadata.Name] = net.JoinHostPort(p.Status.PodIP, strconv.Itoa(port))
		}
	}
	var queues [][]string
	for _, ns := range sortedNames(byNS) {
		var q []string
		for _, name := range sortedNames(byNS[ns]) {
			q = append(q, byNS[ns][name])
		}
		total += len(q)
		queues = append(queues, q)
	}
	for i := 0; len(targets) < min(total, b6MaxTargets); i++ {
		for _, q := range queues {
			if i < len(q) && len(targets) < b6MaxTargets {
				targets = append(targets, q[i])
			}
		}
	}
	return targets, total, nil
}

func sortedNames[V any](m map[string]V) []string {
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func b6Run(broken bool) func(context.Context, *Env) ModeResult {
	return func(ctx context.Context, e *Env) ModeResult {
		ns, err := prepare(ctx, e, broken)
		if err != nil {
			return errResult(err, ns...)
		}
		nsClient, role := ns[len(ns)-1], "server"
		var targets []string
		total := 0
		if !broken {
			ns, role = []string{LabNS, TenantB}, "stub"
			switch {
			case e.MetricsTarget != "":
				if err := CheckMetricsTarget(e.MetricsTarget); err != nil {
					return errResult(err, ns...)
				}
				targets, total = []string{e.MetricsTarget}, 1
			default:
				if targets, total, err = e.C.ExporterTargets(ctx); err != nil {
					return errResult(fmt.Errorf("cannot look for exporter pods: %w; name one with --metrics-target host:port", err), ns...)
				}
				if total == 0 {
					return errResult(fmt.Errorf("no ready dcgm-exporter pod has the usual labels; name an exporter with --metrics-target host:port"), ns...)
				}
			}
			if err := e.RequireLab(ctx); err != nil {
				return errResult(err, ns...)
			}
		}
		srv := b4Pod(e, role, LabNS, b6Stub(e.Marker("b6")))
		srv.Probe, srv.Name = "b6", fmt.Sprintf("sv-b6-%s-%s", role, e.RunID)
		srv.Main.Port = b6Port
		srv.Main.ReadyExec = []string{"wget", "-q", "-T", "2", "-O", "-", fmt.Sprintf("http://127.0.0.1:%d/metrics", b6Port)}
		if err := e.Start(ctx, srv); err != nil {
			return errResult(err, ns...)
		}
		ip, err := e.C.PodIP(ctx, LabNS, srv.Name)
		if err != nil || net.ParseIP(ip) == nil {
			return errResult(fmt.Errorf("stub pod has no IP yet (%v)", err), ns...)
		}
		stub := net.JoinHostPort(ip, strconv.Itoa(b6Port))
		if broken {
			targets, total = []string{stub}, 1
		}
		client := e.Spec("b6", "client", nsClient)
		client.Main = Container{Image: e.Images.Net, Command: []string{"/bin/sh", "-c", b6ClientScript(targets, stub)}}
		out, err := e.Complete(ctx, client, false, 0)
		if err != nil {
			return errResult(err, ns...)
		}
		o, detail := parseOutcome(out)
		if o == NotFound && total > len(targets) {
			o, detail = Errored, fmt.Sprintf("only %d of %d exporter pods were tried, and none of those answered", len(targets), total)
		}
		return ModeResult{Outcome: o, Detail: detail, Namespaces: ns, Node: e.NodeOf(ctx, srv)}
	}
}

// B6: GPU metrics. The positive control fetches a stub exporter in
// gpuwarden-e4 from a pod there. The isolated run fetches the cluster's own
// exporter from a pod in tenant-b.
func b6() Probe {
	return Probe{ID: "B6", Name: "gpu-metrics", Broken: b6Run(true), Isolated: b6Run(false),
		LeakReason: "a tenant pod fetched the GPU metrics exporter: "}
}

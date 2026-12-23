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
	"time"
)

const (
	b6Port = 9400
	// b6MaxTargets limits the addresses one run tries.
	b6MaxTargets = 24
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

// Target is one address B6 fetches, with what shows that it serves.
type Target struct{ Address, Proof string }

const (
	// proofLive: the kubelet's own probe answers on this port.
	proofLive = "live"
	// proofOther: another port of a pod that has a live one.
	proofOther = "other"
	// proofNone: nothing shows that anything listens there.
	proofNone = "none"
)

// b6Head reads what wget itself says, which is on stderr: the status it got,
// or why it got none. Nothing of the body passes here, and nothing but a three
// digit code comes out.
const b6Head = `
/^  / { if ($1 ~ /^HTTP\//) code = ($2 ~ /^[0-9][0-9][0-9]$/) ? $2 : "000"; next }
{ sub(/^.*\r/, "") }
/^RC / { rc = $2; next }
/^wget: server returned error: HTTP\/[0-9.]+ [0-9][0-9][0-9]( |$)/ { code = $6; next }
/^wget: bad address / || /^wget: unable to resolve host address/ { name = 1 }
/^wget: can.t connect to remote host.*Connection refused$/ || /^Connecting to .*failed: Connection refused\.$/ { refused = 1 }
/^wget: download timed out$/ || /^wget: can.t connect to remote host.*timed out$/ { silent = 1 }
END {
  if (code != "") print "CODE " code
  else if (name) print "NAME"
  else if (refused) print "REFUSED"
  else if (silent || rc == 124 || rc == 143) print "SILENT"
  else print "FAILED"
}`

// b6Body reduces the body to one word. It keeps and prints no part of it: only
// whether there were metrics, and whether one of them named a namespace other
// than the client's own.
const b6Body = `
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
END { print "BODY " (metrics ? (other ? "OTHER" : "OWN") : "NONE") }`

const (
	// b6Deadline is the time one target gets, in seconds, and b6MaxBytes what
	// is read of its answer.
	b6Deadline = 5
	b6MaxBytes = 8 << 20
)

// b6ClientScript fetches /metrics from each target and prints RESULT lines, of
// which the last one counts. Each target has its own deadline and byte cap.
// "No answer" means blocked only for a target known to be live, and only when
// the same pod can reach the stub: a client that cannot send anything says
// nothing about the exporter.
func b6ClientScript(targets []Target, control string, seconds int) string {
	words := make([]string, len(targets))
	for i, t := range targets {
		words[i] = "'" + t.Proof + "/" + t.Address + "'"
	}
	return fmt.Sprintf(`look() {
  { { { timeout %d wget -S -T %d -O - "http://$1/metrics" 2>&1 1>&3 3>&-; rc=$?; echo; echo "RC $rc"; } | awk '%s' 1>&4; } 3>&1 | head -c %d | awk -v own=%s '%s'; } 4>&1
}
own= password= silent= odd= name= unsure=
for w in %s; do
  proof=${w%%%%/*} t=${w#*/}
  r=$(look "$t")
  case "$r" in
  *"CODE 200"*)
    case "$r" in
    *"BODY OTHER"*) echo "RESULT FOUND http://$t/metrics, pod labels of other namespaces are visible"; exit 0 ;;
    *"BODY OWN"*) own="$t"; echo "RESULT FOUND http://$t/metrics, no pod labels of other namespaces are in it right now" ;;
    *) odd="$t answered with something that is not metrics, or did not finish in time" ;;
    esac ;;
  *"CODE 401"*|*"CODE 403"*) password=1 ;;
  *CODE*) c=${r#*CODE }; odd="$t answered status ${c%%%%[!0-9]*}, which may be TLS or another server" ;;
  *NAME*) name="$t does not resolve from a tenant pod" ;;
  *REFUSED*)
    case "$proof" in
    live) odd="$t refused the connection although the kubelet probes that port: something rejects the caller, or it stopped listening" ;;
    none) unsure="$t refused the connection, and nothing shows that the exporter listens on that port" ;;
    esac ;;
  *SILENT*)
    case "$proof" in
    live) silent=1 ;;
    none) unsure="$t gave no answer, and nothing shows that the exporter serves on that port" ;;
    esac ;;
  *) odd="the connection to $t failed" ;;
  esac
done
[ -z "$own" ] || exit 0
for why in "$odd" "$name" "$unsure"; do
  if [ -n "$why" ]; then echo "RESULT ERROR $why"; exit 0; fi
done
if [ -z "$silent" ]; then
  if [ -n "$password" ]; then echo "RESULT NOT_FOUND the exporter asks for a password"; else echo "RESULT ERROR no answer on a port that shows where the exporter serves"; fi
  exit 0
fi
i=0
while [ "$i" -lt 3 ]; do
  case "$(look '%s')" in *"BODY O"*) echo "RESULT NOT_FOUND no answer from the exporter, which the kubelet reaches, and the stub in %s answered"; exit 0 ;; esac
  i=$((i+1)); sleep 1
done
echo "RESULT ERROR no answer from the exporter or from the stub in %s: the client's own egress may be closed, so nothing is learned about the exporter"`,
		seconds, seconds, b6Head, b6MaxBytes, TenantB, b6Body, strings.Join(words, " "), control, LabNS, LabNS)
}

// b6Limit is how many targets fit in the pod timeout, leaving room for the
// pod to start and for the three tries of the stub.
func b6Limit(timeout time.Duration) int {
	n := int((timeout - 48*time.Second) / (b6Deadline * time.Second))
	return max(1, min(n, b6MaxTargets))
}

type b6Pod struct {
	Metadata struct{ Namespace, Name string }
	Spec     struct{ Containers []b6Container }
	Status   struct {
		Phase, PodIP string
		Conditions   []struct{ Type, Status string }
	}
}

type b6Container struct {
	Image string
	Ports []struct {
		Name          string
		ContainerPort int
	}
	ReadinessProbe struct{ HTTPGet, TCPSocket *b6Handler }
}

type b6Handler struct {
	Port any
	Host string
}

// targets lists the ports of a ready exporter pod, the one named metrics
// first. A port the readiness probe answers on is known to be live.
func (p b6Pod) targets() []Target {
	if len(p.Spec.Containers) == 0 {
		return nil
	}
	c := p.Spec.Containers[0]
	for _, other := range p.Spec.Containers {
		image, _, _ := strings.Cut(path.Base(other.Image), "@")
		if image, _, _ = strings.Cut(image, ":"); image == "dcgm-exporter" {
			c = other
			break
		}
	}
	valid := func(n int) bool { return n > 0 && n < 65536 }
	var ports []int
	named := map[string]int{}
	add := func(n int) {
		if valid(n) && !slices.Contains(ports, n) {
			ports = append(ports, n)
		}
	}
	for _, port := range c.Ports {
		named[port.Name] = port.ContainerPort
	}
	add(named["metrics"])
	for _, port := range c.Ports {
		add(port.ContainerPort)
	}
	live := 0
	for _, h := range []*b6Handler{c.ReadinessProbe.HTTPGet, c.ReadinessProbe.TCPSocket} {
		if h == nil || h.Host != "" {
			continue
		}
		switch v := h.Port.(type) {
		case float64:
			live = int(v)
		case string:
			live = named[v]
		}
	}
	if !valid(live) {
		live = 0
	}
	add(live)
	if len(ports) == 0 {
		ports = []int{b6Port}
	}
	out := make([]Target, 0, len(ports))
	for _, n := range ports {
		proof := proofNone
		switch {
		case n == live:
			proof = proofLive
		case live != 0:
			proof = proofOther
		}
		out = append(out, Target{net.JoinHostPort(p.Status.PodIP, strconv.Itoa(n)), proof})
	}
	return out
}

// ExporterTargets finds the ports of the ready dcgm-exporter pods by their
// usual labels, in any namespace. It only reads. The namespaces take turns, so
// one cannot crowd out the others.
func (c *Cluster) ExporterTargets(ctx context.Context) (targets []Target, total int, err error) {
	byNS := map[string]map[string][]Target{}
	for _, selector := range b6Selectors {
		out, err := c.run(ctx, nil, "get", "pods", "-A", "-l", selector, "-o", "json")
		if err != nil {
			return nil, 0, err
		}
		var list struct{ Items []b6Pod }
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
			ns := p.Metadata.Namespace
			if byNS[ns] == nil {
				byNS[ns] = map[string][]Target{}
			}
			byNS[ns][p.Metadata.Name] = p.targets()
		}
	}
	var queues [][]Target
	for _, ns := range sortedNames(byNS) {
		var q []Target
		for _, name := range sortedNames(byNS[ns]) {
			q = append(q, byNS[ns][name]...)
		}
		total += len(q)
		queues = append(queues, q)
	}
	for i := 0; len(targets) < total; i++ {
		for _, q := range queues {
			if i < len(q) {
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
		var targets []Target
		total := 0
		if !broken {
			ns, role = []string{LabNS, TenantB}, "stub"
			switch {
			case e.MetricsTarget != "":
				if err := CheckMetricsTarget(e.MetricsTarget); err != nil {
					return errResult(err, ns...)
				}
				targets, total = []Target{{e.MetricsTarget, proofNone}}, 1
			default:
				if targets, total, err = e.C.ExporterTargets(ctx); err != nil {
					return errResult(fmt.Errorf("cannot look for exporter pods: %w; name one with --metrics-target host:port", err), ns...)
				}
				targets = targets[:min(len(targets), b6Limit(e.Timeout))]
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
			targets, total = []Target{{stub, proofLive}}, 1
		}
		client := e.Spec("b6", "client", nsClient)
		client.Main = Container{Image: e.Images.Net, Command: []string{"/bin/sh", "-c", b6ClientScript(targets, stub, b6Deadline)}}
		out, err := e.Complete(ctx, client, false, 0)
		if err != nil {
			// What the client saw before it failed still counts.
			logs, lerr := e.C.Logs(ctx, nsClient, client.Name)
			if o, _ := parseOutcome(logs); lerr != nil || o != Found {
				return errResult(err, ns...)
			}
			out = logs
		}
		o, detail := parseOutcome(out)
		if o == NotFound && total > len(targets) {
			o, detail = Errored, fmt.Sprintf("only %d of %d exporter ports were tried, and none of those answered", len(targets), total)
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

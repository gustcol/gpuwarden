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
	b6MaxTargets = 64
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
	// proofNone: nothing shows that anything listens there.
	proofNone = "none"
	// proofUnknown: the exporter could not be told from the pod's containers.
	proofUnknown = "unknown"
)

// b6Read reduces an answer to a status and one word. It keeps and prints no
// part of it: only the three digits of the status line, whether there were GPU
// metrics or other metrics, and whether a label named a namespace other than
// the client's own. The caller splits the lines at "," and "{" first, so each
// label stands alone and no line is copied over and over.
const b6Read = `
NR == 1 { if ($0 ~ /^HTTP\/1\.[0-9] [0-9][0-9][0-9]( |$)/) code = $2; next }
/^# TYPE (DCGM_FI_|gpu_|xpum_)/ || /^(DCGM_FI_|gpu_|xpum_)[A-Za-z0-9_:]*( |$)/ { gpu = 1 }
/^# TYPE [A-Za-z_:]/ { some = 1 }
/^[A-Za-z_]*[Nn][Aa][Mm][Ee][Ss][Pp][Aa][Cc][Ee]="/ {
  line = tolower($0)
  if (match(line, /^(namespace|kube_namespace|pod_namespace|exported_namespace)="[^"]+"/)) {
    value = substr(line, 1, RLENGTH - 1)
    sub(/^[^"]*"/, "", value)
    if (value != own) other = 1
  }
}
END {
  print "CODE " (code != "" ? code : "none")
  print "BODY " (gpu ? (other ? "OTHER" : "OWN") : (some ? "METRICS" : "NONE"))
}`

const (
	// b6Deadline is the time one target gets to answer, in seconds, b6Grace
	// what reading the answer may take on top, and b6MaxBytes what is read.
	b6Deadline = 5
	b6Grace    = 4
	b6MaxBytes = 8 << 20
)

// b6ClientScript fetches /metrics from each target and prints RESULT lines, of
// which the last one counts. The connect is tested on its own with nc, because
// a fetch does not say whether a connection that gave no answer ever opened.
// The request is written with nc too, so that no redirect is followed. Each
// target has its own deadline and byte cap, over the reading as well.
//
//	proof   connect    answer                   result
//	any     opened     metrics                  FOUND
//	any     opened     other, none, cut off     ERROR
//	known   opened     401                      NOT_FOUND
//	unknown opened     401                      ERROR
//	any     refused    -                        ERROR
//	live    timed out  -                        NOT_FOUND
//	other   timed out  -                        ERROR
//
// NOT_FOUND needs every target to be in one of its two rows. A refused
// connection is not one: some network plugins reject instead of dropping, but
// that looks the same as nothing listening. 401 is one, because the exporter
// answered and gave the pod nothing without a password, which is what turning
// on authentication is for. A dropped connect also needs the same pod to reach
// the stub: a client that cannot send anything says nothing about the
// exporter.
func b6ClientScript(targets []Target, control string, seconds int) string {
	words := make([]string, len(targets))
	for i, t := range targets {
		words[i] = "'" + t.Proof + "/" + t.Address + "'"
	}
	return fmt.Sprintf(`connect() {
  p=${1##*:} h=${1%%:*}; h=${h#[}; h=${h%%]}
  o=$(timeout %d nc -v -z -w %d "$h" "$p" 2>&1 </dev/null; echo "RC $?")
  case "$o" in
  *"bad address"*|*"not known"*) echo NAME ;;
  *") open"*|*"succeeded!"*) echo OPEN ;;
  *"timed out"*|*"RC 124"|*"RC 143") echo TIMEOUT ;;
  *"Connection refused"*|"RC 1") echo REFUSED ;;
  *) echo FAILED ;;
  esac
}
fetch() {
  p=${1##*:} h=${1%%:*}; h=${h#[}; h=${h%%]}
  printf 'GET /metrics HTTP/1.0\r\nHost: %%s\r\nConnection: close\r\n\r\n' "$1" | timeout %d nc "$h" "$p" 2>/dev/null |
    head -c %d | tr -d '\r' | tr ',{' '\n\n' | fold -b -w 4096 | timeout %d awk -v own=%s '%s'
}
own= password= dropped= why=
for w in %s; do
  proof=${w%%%%/*} t=${w#*/}
  case "$(connect "$t")" in
  OPEN)
    r=$(fetch "$t")
    case "$r" in
    *"CODE 200"*)
      case "$r" in
      *"BODY OTHER"*) echo "RESULT FOUND http://$t/metrics, pod labels of other namespaces are visible"; exit 0 ;;
      *"BODY OWN"*) own="$t"; echo "RESULT FOUND http://$t/metrics, no pod labels of other namespaces are in it right now" ;;
      *"BODY METRICS"*) why="$t is reachable and answered with other metrics than those of a GPU" ;;
      *) why="$t is reachable and answered with something that is not metrics, or did not finish in time" ;;
      esac ;;
    *"CODE 401"*)
      if [ "$proof" = unknown ]; then why="$t asks for a password, but it could not be told that it is the exporter"; else password=1; fi ;;
    *"CODE none"*|"") why="$t is reachable and gave no answer in time" ;;
    *) c=${r#*CODE }; why="$t is reachable and answered status ${c%%%%[!0-9]*}, which may be TLS, a redirect or another server" ;;
    esac ;;
  TIMEOUT)
    if [ "$proof" = live ]; then dropped=1; else why="the connect to $t timed out, and nothing shows that the exporter serves on that port"; fi ;;
  REFUSED) why="$t refused the connection: nothing listens there, or something rejects the caller" ;;
  NAME) why="$t does not resolve from a tenant pod" ;;
  *) why="the connect to $t failed" ;;
  esac
done
[ -z "$own" ] || exit 0
if [ -n "$why" ]; then echo "RESULT ERROR $why"; exit 0; fi
if [ -z "$dropped" ]; then
  if [ -n "$password" ]; then echo "RESULT NOT_FOUND the exporter asks for a password"; else echo "RESULT ERROR no target was tried"; fi
  exit 0
fi
i=0
while [ "$i" -lt 3 ]; do
  if [ "$(connect '%s')" = OPEN ]; then
    case "$(fetch '%s')" in *"BODY OW"*|*"BODY OT"*) echo "RESULT NOT_FOUND the connect to every port the kubelet probes timed out or asked for a password, and the stub in %s answered"; exit 0 ;; esac
  fi
  i=$((i+1)); sleep 1
done
echo "RESULT ERROR no connection to the exporter or to the stub in %s: the client's own egress may be closed, so nothing is learned about the exporter"`,
		seconds+1, seconds, seconds, b6MaxBytes, seconds+b6Grace, TenantB, b6Read, strings.Join(words, " "), control, control, LabNS, LabNS)
}

// b6Limit is how many targets fit in the pod timeout, leaving room for the
// pod to start and for the three tries of the stub.
func b6Limit(timeout time.Duration) int {
	// The longest a target takes: a second to connect, then the deadline and
	// the grace for reading.
	n := int((timeout - 48*time.Second) / ((1 + b6Deadline + b6Grace) * time.Second))
	return max(1, min(n, b6MaxTargets))
}

type b6Pod struct {
	Metadata struct{ Namespace, Name, UID string }
	Spec     struct{ Containers []b6Container }
	Status   struct {
		Phase, PodIP string
		Conditions   []struct{ Type, Status string }
	}
}

type b6Container struct {
	Image string
	Ports []struct {
		Name, Protocol string
		ContainerPort  int
	}
	ReadinessProbe struct{ HTTPGet, TCPSocket *b6Handler }
}

type b6Handler struct {
	Port any
	Host string
}

// targets lists every declared TCP port of a ready pod: those of the exporter's
// container first, the one named metrics ahead, then the others. A port of the
// exporter that the readiness probe answers on is known to be live. When no
// container has an image name of the exporter, no port can count as blocked.
func (p b6Pod) targets() []Target {
	exporter := slices.IndexFunc(p.Spec.Containers, func(c b6Container) bool {
		image, _, _ := strings.Cut(path.Base(c.Image), "@")
		image, _, _ = strings.Cut(image, ":")
		return strings.HasSuffix(image, "dcgm-exporter")
	})
	valid := func(n int) bool { return n > 0 && n < 65536 }
	var ports []int
	add := func(n int) {
		if valid(n) && !slices.Contains(ports, n) {
			ports = append(ports, n)
		}
	}
	declared := func(c b6Container) {
		for _, port := range c.Ports {
			if port.Protocol == "" || port.Protocol == "TCP" {
				add(port.ContainerPort)
			}
		}
	}
	live := 0
	if exporter >= 0 {
		c := p.Spec.Containers[exporter]
		named := map[string]int{}
		for _, port := range c.Ports {
			named[port.Name] = port.ContainerPort
		}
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
		add(named["metrics"])
		declared(c)
		add(live)
		if len(ports) == 0 {
			add(b6Port)
		}
	}
	for _, c := range p.Spec.Containers {
		declared(c)
	}
	if len(ports) == 0 {
		add(b6Port)
	}
	out := make([]Target, 0, len(ports))
	for _, n := range ports {
		proof := proofNone
		switch {
		case exporter < 0:
			proof = proofUnknown
		case n == live:
			proof = proofLive
		}
		out = append(out, Target{net.JoinHostPort(p.Status.PodIP, strconv.Itoa(n)), proof})
	}
	return out
}

// Exporters is what the labels of dcgm-exporter find.
type Exporters struct {
	// Targets are the ports to try, and Total counts them.
	Targets []Target
	Total   int
	// Tested are the ready pods, and Skipped those that are neither ready
	// nor finished, as namespace/name.
	Tested, Skipped []string
	// state tells one set of pods from another.
	state string
}

// ExporterTargets finds the ports of the dcgm-exporter pods by their usual
// labels, in any namespace. It only reads. The namespaces take turns, so one
// cannot crowd out the others.
func (c *Cluster) ExporterTargets(ctx context.Context) (Exporters, error) {
	var found Exporters
	pods := map[string]b6Pod{}
	for _, selector := range b6Selectors {
		out, err := c.run(ctx, nil, "get", "pods", "-A", "-l", selector, "-o", "json")
		if err != nil {
			return found, err
		}
		var list struct{ Items []b6Pod }
		if err := json.Unmarshal([]byte(out), &list); err != nil {
			return found, fmt.Errorf("cannot parse the pod list: %w", err)
		}
		for _, p := range list.Items {
			if p.Status.Phase != "Succeeded" && p.Status.Phase != "Failed" {
				pods[p.Metadata.Namespace+"/"+p.Metadata.Name] = p
			}
		}
	}
	byNS := map[string][]Target{}
	var state strings.Builder
	for _, id := range sortedNames(pods) {
		p := pods[id]
		ready := slices.ContainsFunc(p.Status.Conditions, func(c struct{ Type, Status string }) bool {
			return c.Type == "Ready" && c.Status == "True"
		})
		fmt.Fprintf(&state, "%s %s %s %t\n", id, p.Metadata.UID, p.Status.PodIP, ready)
		if p.Status.Phase != "Running" || !ready || net.ParseIP(p.Status.PodIP) == nil {
			found.Skipped = append(found.Skipped, id)
			continue
		}
		found.Tested = append(found.Tested, id)
		byNS[p.Metadata.Namespace] = append(byNS[p.Metadata.Namespace], p.targets()...)
	}
	found.state = state.String()
	namespaces := sortedNames(byNS)
	for _, ns := range namespaces {
		found.Total += len(byNS[ns])
	}
	for i := 0; len(found.Targets) < found.Total; i++ {
		for _, ns := range namespaces {
			if i < len(byNS[ns]) {
				found.Targets = append(found.Targets, byNS[ns][i])
			}
		}
	}
	return found, nil
}

// podNames lists a few pods.
func podNames(names []string) string {
	if len(names) > 8 {
		return strings.Join(names[:8], ", ") + fmt.Sprintf(" and %d more", len(names)-8)
	}
	return strings.Join(names, ", ")
}

// judge puts what the client saw next to which pods there were. "Blocked"
// stands only when every one of them was tried and is still the same.
func (c *Cluster) judge(ctx context.Context, o Outcome, detail string, found Exporters, tried int) (Outcome, string) {
	if o == NotFound {
		after, err := c.ExporterTargets(ctx)
		switch {
		case len(found.Skipped) > 0:
			o, detail = Errored, "these exporter pods were not tested, because they are not ready: "+podNames(found.Skipped)
		case found.Total > tried:
			o, detail = Errored, fmt.Sprintf("only %d of %d exporter ports were tried, and none of those answered; a longer --timeout tries more", tried, found.Total)
		case err != nil:
			o, detail = Errored, "cannot list the exporter pods again: "+err.Error()
		case after.state != found.state:
			o, detail = Errored, "the exporter pods changed while the probe ran"
		}
	}
	return o, detail + "; pods tested: " + podNames(found.Tested)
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
		var found Exporters
		if !broken {
			ns, role = []string{LabNS, TenantB}, "stub"
			switch {
			case e.MetricsTarget != "":
				if err := CheckMetricsTarget(e.MetricsTarget); err != nil {
					return errResult(err, ns...)
				}
				targets = []Target{{e.MetricsTarget, proofNone}}
			default:
				if found, err = e.C.ExporterTargets(ctx); err != nil {
					return errResult(fmt.Errorf("cannot look for exporter pods: %w; name one with --metrics-target host:port", err), ns...)
				}
				if found.Total == 0 {
					why := "no ready dcgm-exporter pod has the usual labels"
					if len(found.Skipped) > 0 {
						why += ", and these were not tested because they are not ready: " + podNames(found.Skipped)
					}
					return errResult(fmt.Errorf("%s; name an exporter with --metrics-target host:port", why), ns...)
				}
				targets = found.Targets[:min(found.Total, b6Limit(e.Timeout))]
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
			targets = []Target{{stub, proofLive}}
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
		if found.Total > 0 {
			o, detail = e.C.judge(ctx, o, detail, found, len(targets))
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

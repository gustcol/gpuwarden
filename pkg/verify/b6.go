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
	// b6MaxTargets limits the addresses in one client's script.
	b6MaxTargets = 2000
	// b6Parallel is how many connects run at once.
	b6Parallel = 16
	// b6Settle is how long after its start the client looks the second time.
	// A network plugin may program a new pod's rules after the pod has
	// started. On k3s that took up to about 2 seconds, and Kubernetes gives no
	// bound, so this is many times that and still fits the default --timeout.
	b6Settle = 30 * time.Second
	// b6Overhead is the part of the wait that is not for the targets: the
	// start of the client pod, the wait for its second look and the three
	// tries of the stub.
	b6Overhead = 105*time.Second + b6Settle
	// b6Cap is the longest the probe waits unless --timeout says otherwise.
	b6Cap = 30 * time.Minute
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
	// b6Connect is how long one connect may take.
	b6Connect = 3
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
//
// With settle the client looks twice, since a policy can apply late on a new
// pod. The first look is one connect and fetch of up to b6Parallel targets
// right away. The table above is the second look, settle after the start. A
// target that the first look read, or that took its connect and gave no
// answer, counts as serving in the second one. When the second look is not a
// leak by itself, the first one adds:
//
//	first look   second look                   result
//	metrics      blocked, refused or unclear   FOUND early <target> own|other blocked|refused|unclear
//	401          any                           as the second look
//	else, open   blocked                       FOUND reached <target>
//	else, open   not blocked                   as the second look
//
// Blocked here is every target timed out or asked for a password, whether or
// not the stub answered: a tenant's own egress policy closes both.
func b6ClientScript(targets []Target, control string, seconds int, budget, settle time.Duration) string {
	connects, read := 2*(min(seconds, b6Connect)+1), seconds+b6Grace
	allowed := int(budget / time.Second)
	words := make([]string, len(targets))
	for i, t := range targets {
		words[i] = "'" + t.Proof + "/" + t.Address + "'"
	}
	return fmt.Sprintf(`dial() {
  p=${1##*:} h=${1%%:*}; h=${h#[}; h=${h%%]}
  # No timeout around it: nc -w bounds the connect, and BusyBox timeout leaves
  # a process behind for a second, which adds up over many targets.
  o=$(nc -v -z -w %d "$h" "$p" 2>&1 </dev/null; echo "RC $?")
  case "$o" in
  *"bad address"*|*"not known"*) echo NAME ;;
  *") open"*|*"succeeded!"*) echo OPEN ;;
  *"timed out"*) echo TIMEOUT ;;
  *"Connection refused"*|"RC 1") echo REFUSED ;;
  *) echo FAILED ;;
  esac
}
# A busy host can lose one connect, so a port is dropped only when two time out.
# A connect that could not be made at all, as when no process can start, is
# tried again a second later.
connect() {
  c=$(dial "$1")
  case "$c" in
  TIMEOUT) c=$(dial "$1") ;;
  FAILED) sleep 1; c=$(dial "$1") ;;
  esac
  echo "$c"
}
# The request side stays open until the answer starts: closed at once, a Go
# server cancels the request and sends nothing. By the first byte it has
# gathered the metrics. BusyBox nc only ends once this side is closed.
fetch() {
  p=${1##*:} h=${1%%:*}; h=${h#[}; h=${h%%]}
  f=/tmp/b6.$$.$2
  rm -f "$f"
  { printf 'GET /metrics HTTP/1.0\r\nHost: %%s\r\nConnection: close\r\n\r\n' "$1"
    i=0
    while [ "$i" -lt %d ] && [ ! -e "$f" ]; do sleep 0.2 || sleep 1; i=$((i+1)); done
  } | { timeout %d nc "$h" "$p" 2>/dev/null; : >"$f"; } |
    { dd bs=1 count=12 2>/dev/null; : >"$f"; cat; } |
    head -c %d | tr -d '\r' | tr ',{' '\n\n' | fold -b -w 4096 | timeout %d awk -v own=%s '%s'
}
set -f
own= password= dropped= why= tried=0 out= total=0 seen2= early= reached= served= gone= refused=
%sstart=$(date +%%s)
spent() { echo $(($(date +%%s) - start)); }
set -- %s
total=$#
while [ "$#" -gt 0 ] && [ -z "$out" ]; do
  [ "$tried" -eq 0 ] || [ $(($(spent) + %d)) -le %d ] || break
  batch= n=0
  while [ "$#" -gt 0 ] && [ "$n" -lt %d ]; do batch="$batch $1"; n=$((n+1)); shift; done
  seen=$(for w in $batch; do ( r=$(connect "${w#*/}"); echo "$w $r" ) & done; wait)
  for w in $batch; do
  proof=${w%%%%/*} t=${w#*/}
  case " $served " in *" $t "*) proof=live ;; esac
  case "$seen" in
  *"$w OPEN"*)
    if [ "$tried" -gt 0 ] && [ $(($(spent) + %d)) -gt %d ]; then out=1; break; fi
    r=$(fetch "$t")
    case "$r" in
    *"CODE 200"*)
      case "$r" in
      *"BODY OTHER"*) seen2=1; echo "RESULT FOUND http://$t/metrics, pod labels of other namespaces are visible"; exit 0 ;;
      *"BODY OWN"*) own="$t" seen2=1; echo "RESULT FOUND http://$t/metrics, no pod labels of other namespaces are in it right now" ;;
      *"BODY METRICS"*) why="$t is reachable and answered with other metrics than those of a GPU" ;;
      *) why="$t is reachable and answered with something that is not metrics, or did not finish in time" ;;
      esac ;;
    *"CODE 401"*)
      if [ "$proof" = unknown ]; then why="$t asks for a password, but it could not be told that it is the exporter"; else password=1; fi ;;
    *"CODE none"*|"") why="$t is reachable and gave no answer in time" ;;
    *) c=${r#*CODE }; why="$t is reachable and answered status ${c%%%%[!0-9]*}, which may be TLS, a redirect or another server" ;;
    esac ;;
  *"$w TIMEOUT"*)
    if [ "$proof" = live ]; then dropped=1 gone="$gone $t"; else why="the connect to $t timed out, and nothing shows that the exporter serves on that port"; fi ;;
  *"$w REFUSED"*) refused="$refused $t" why="$t refused the connection: nothing listens there, or something rejects the caller, as some network policy controllers do" ;;
  *"$w NAME"*) why="$t does not resolve from a tenant pod" ;;
  *) why="the connect to $t failed" ;;
  esac
  tried=$((tried+1))
  done
done
[ -z "$own" ] || exit 0
if [ "$tried" -lt "$total" ]; then echo "RESULT ERROR tried $tried of $total exporter ports in the time given, $((total-tried)) are left; --timeout %s covers all"; exit 0; fi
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
		min(seconds, b6Connect), (seconds+1)*5, seconds, b6MaxBytes, seconds+b6Grace, TenantB, b6Read,
		b6FirstLook(words, settle), strings.Join(words, " "), connects, allowed, b6Parallel, read, allowed,
		b6Need(len(targets)), control, control, LabNS, LabNS)
}

// b6FirstLook is the part of the script that looks right after the start, waits
// until settle has passed and, when the script ends, sets what it saw next to
// the second look.
func b6FirstLook(words []string, settle time.Duration) string {
	if settle <= 0 {
		return ""
	}
	return fmt.Sprintf(`born=$(date +%%s)
n=0
first=$(for w in %s; do n=$((n+1)); (
  proof=${w%%%%/*} t=${w#*/}
  [ "$(dial "$t")" = OPEN ] || exit 0
  r=$(fetch "$t" $n)
  case "$r" in
  *"CODE 200"*"BODY OTHER"*) echo "READ $t other" ;;
  *"CODE 200"*"BODY OWN"*) echo "READ $t own" ;;
  *"CODE 401"*) ;;
  *) [ "$proof" = unknown ] || echo "REACHED $t" ;;
  esac ) & done; wait)
while read -r kind t labels; do
  case "$kind" in
  READ) served="$served $t"; [ -n "$early" ] && [ "$labels" != other ] || early="$t $labels" ;;
  REACHED) served="$served $t"; reached="$reached $t" ;;
  esac
done <<EOF
$first
EOF
# Should the client be stopped later, what it read is on record.
[ -z "$early" ] || echo "RESULT FOUND early $early unclear"
finish() {
  [ -z "$seen2" ] || return 0
  blocked=
  [ -n "$why" ] || [ -z "$dropped$password" ] || [ "$tried" -lt "$total" ] || blocked=1
  if [ -n "$early" ]; then
    later=unclear
    [ -z "$blocked" ] || later=blocked
    case " $refused " in *" ${early%%%% *} "*) later=refused ;; esac
    echo "RESULT FOUND early $early $later"
  elif [ -n "$blocked" ]; then
    # Only one that the second look found blocked.
    for t in $reached; do
      case " $gone " in *" $t "*) echo "RESULT FOUND reached $t"; return ;; esac
    done
  fi
}
trap finish EXIT
left=$((born + %d - $(date +%%s)))
[ "$left" -le 0 ] || sleep "$left"
`, strings.Join(words[:min(len(words), b6Parallel)], " "), int(settle/time.Second))
}

// b6Detail says what a leak was: what the second look got, or what only the
// first one did and what to do about it.
func b6Detail(found string) string {
	const fix = "; an ingress NetworkPolicy on the exporter's pods is the usual fix, and where there is one already, a password on the exporter"
	words := strings.Fields(found)
	switch {
	case len(words) == 4 && words[0] == "early":
		labels := "no pod labels of other namespaces were in it then"
		if words[2] == "other" {
			labels = "pod labels of other namespaces were visible"
		}
		const late = ". A policy most likely starts late on new pods, so a new pod can read for a moment"
		var later string
		switch words[3] {
		case "blocked":
			later = fmt.Sprintf("was blocked %s later", b6Settle) + late
		case "refused":
			later = fmt.Sprintf("the connection was refused %s later", b6Settle) + late
		default:
			later = fmt.Sprintf("what it got %s later is not clear", b6Settle)
		}
		return fmt.Sprintf("fetched the GPU metrics exporter right after it started and %s (http://%s/metrics, %s)", later, words[1], labels) + fix
	case len(words) == 2 && words[0] == "reached":
		return fmt.Sprintf("reached the GPU metrics exporter on %s right after it started and got no GPU metrics, and was blocked %s later. "+
			"A policy most likely starts late on new pods, so a pod that is answered sooner can read in that moment", words[1], b6Settle) + fix
	}
	return "fetched the GPU metrics exporter: " + found
}

// b6Need is the wait that covers every target in the worst case: all connects
// time out twice and every answer takes as long as it may.
func b6Need(targets int) time.Duration {
	connects := (targets + b6Parallel - 1) / b6Parallel * 2 * (b6Connect + 1)
	return b6Overhead + time.Duration(connects+targets*(b6Deadline+b6Grace))*time.Second
}

// b6Wait is how long the client pod gets. Without --timeout it grows with the
// targets, up to b6Cap. What is not used is not spent: the client ends when it
// is done.
func b6Wait(targets int, fixed bool, timeout time.Duration) time.Duration {
	if fixed {
		return timeout
	}
	return max(timeout, min(b6Need(targets), b6Cap))
}

// b6Budget is the part of the wait the client may spend on targets.
func b6Budget(wait time.Duration) time.Duration {
	return max(wait-b6Overhead, 20*time.Second)
}

type b6Pod struct {
	Metadata struct{ Namespace, Name, UID, DeletionTimestamp string }
	Spec     struct {
		HostNetwork                                     bool
		Containers, InitContainers, EphemeralContainers []b6Container
	}
	Status struct {
		Phase, PodIP string
		PodIPs       []struct{ IP string }
		Conditions   []struct{ Type, Status string }
	}
}

type b6Env struct {
	Name, Value string
	ValueFrom   *struct{}
}

type b6Container struct {
	Image, RestartPolicy string
	Command, Args        []string
	Env                  []b6Env
	EnvFrom              []struct{}
	VolumeMounts         []struct{ MountPath string }
	Ports                []struct {
		Name, Protocol          string
		ContainerPort, HostPort int
	}
	ReadinessProbe struct{ HTTPGet, TCPSocket *b6Handler }
}

type b6Handler struct {
	Port any
	Host string
}

func (c b6Container) exporter() bool {
	image, _, _ := strings.Cut(path.Base(c.Image), "@")
	image, _, _ = strings.Cut(image, ":")
	return strings.HasSuffix(image, "dcgm-exporter")
}

func validPort(n int) bool { return n > 0 && n < 65536 }

// listen is the port the exporter is set to serve on, and whether its settings
// say so for certain. A flag wins over the variable, and both over the config
// file. With nothing set it is 9400.
func (c b6Container) listen() (int, bool) {
	address, set, sure, file := "", false, true, len(c.EnvFrom) > 0
	for _, e := range c.Env {
		switch e.Name {
		case "DCGM_EXPORTER_LISTEN":
			address, set, sure = e.Value, true, e.ValueFrom == nil
		case "DCGM_EXPORTER_CONFIG_FILE":
			file = true
		case "DCGM_EXPORTER_SYSTEMD_SOCKET":
			return b6Port, false
		}
	}
	// A wrapper can change anything.
	if len(c.Command) > 0 && (path.Base(c.Command[0]) != "dcgm-exporter") {
		return b6Port, false
	}
	words := slices.Concat(c.Command, c.Args)
	for i, w := range words {
		name, v, has := strings.Cut(w, "=")
		switch strings.TrimLeft(name, "-") {
		case "address", "a":
			if !has && i+1 < len(words) {
				v = words[i+1]
			}
			address, set, sure = v, true, true
		case "config-file":
			file = true
		case "web-systemd-socket":
			return b6Port, false
		}
	}
	if !set {
		for _, m := range c.VolumeMounts {
			dir := path.Clean(m.MountPath)
			file = file || strings.HasPrefix("/etc/dcgm-exporter/config.yaml/", strings.TrimSuffix(dir, "/")+"/")
		}
		return b6Port, !file
	}
	_, port, err := net.SplitHostPort(address)
	n, perr := strconv.Atoi(port)
	if !sure || err != nil || perr != nil || !validPort(n) {
		return b6Port, false
	}
	return n, true
}

// settledByVariable says whether setting the listen address on the container
// would make its port certain. It does not under a wrapper or a systemd socket.
func (c b6Container) settledByVariable() bool {
	c.Env = append(slices.Clone(c.Env), b6Env{Name: "DCGM_EXPORTER_LISTEN", Value: ":9400"})
	_, sure := c.listen()
	return sure
}

// serving lists the containers that run as long as the pod does: the plain
// ones and the native sidecars.
func (p b6Pod) serving() []b6Container {
	out := slices.Clone(p.Spec.Containers)
	for _, c := range p.Spec.InitContainers {
		if c.RestartPolicy == "Always" {
			out = append(out, c)
		}
	}
	return out
}

// targets lists the ports of a ready pod: what the exporter is set to listen on,
// its declared ports with the one named metrics ahead, and those of the other
// containers. A port of the exporter that the readiness probe answers on is
// known to be live. When no container has an image name of the exporter, no
// port can count as blocked. unsure says what about the pod leaves it unknown
// whether these ports are all there is.
func (p b6Pod) targets() (out []Target, unsure []string) {
	containers := p.serving()
	var ports []int
	add := func(n int) {
		if validPort(n) && !slices.Contains(ports, n) {
			ports = append(ports, n)
		}
	}
	tcp := func(c b6Container) (found []int) {
		for _, port := range c.Ports {
			if (port.Protocol == "" || port.Protocol == "TCP") && validPort(port.ContainerPort) {
				found = append(found, port.ContainerPort)
			}
		}
		return found
	}
	live, identified := map[int]bool{}, false
	for _, c := range containers {
		if !c.exporter() {
			continue
		}
		identified = true
		named := map[string]int{}
		for _, port := range c.Ports {
			named[port.Name] = port.ContainerPort
		}
		listen, sure := c.listen()
		if !sure {
			why := "it is not sure which port the exporter listens on"
			if c.settledByVariable() {
				why += "; setting DCGM_EXPORTER_LISTEN on its container settles it"
			}
			unsure = append(unsure, why)
		}
		add(named["metrics"])
		add(listen)
		for _, n := range tcp(c) {
			add(n)
		}
		for _, h := range []*b6Handler{c.ReadinessProbe.HTTPGet, c.ReadinessProbe.TCPSocket} {
			if h == nil || h.Host != "" {
				continue
			}
			n := 0
			switch v := h.Port.(type) {
			case float64:
				n = int(v)
			case string:
				n = named[v]
			}
			if validPort(n) {
				live[n] = true
				add(n)
			}
		}
	}
	if !identified {
		unsure = append(unsure, "no container has the image name of the exporter")
	}
	for _, c := range containers {
		if !c.exporter() && len(tcp(c)) == 0 {
			unsure = append(unsure, "a container beside the exporter declares no TCP port")
		}
		for _, port := range c.Ports {
			if port.HostPort != 0 && !p.Spec.HostNetwork {
				unsure = append(unsure, "it declares a hostPort, which is not tried")
			}
		}
		for _, n := range tcp(c) {
			add(n)
		}
	}
	if len(p.Spec.EphemeralContainers) > 0 {
		unsure = append(unsure, "it has an ephemeral container, whose ports are not declared")
	}
	if len(ports) == 0 {
		add(b6Port)
	}
	for _, ip := range p.ips() {
		for _, n := range ports {
			proof := proofNone
			switch {
			case !identified:
				proof = proofUnknown
			case live[n]:
				proof = proofLive
			}
			out = append(out, Target{net.JoinHostPort(ip, strconv.Itoa(n)), proof})
		}
	}
	return out, unsure
}

// ips are the addresses of the pod, one for each family.
func (p b6Pod) ips() []string {
	var out []string
	for _, a := range p.Status.PodIPs {
		if net.ParseIP(a.IP) != nil {
			out = append(out, a.IP)
		}
	}
	if len(out) == 0 && net.ParseIP(p.Status.PodIP) != nil {
		out = []string{p.Status.PodIP}
	}
	return out
}

// Exporters is what the labels of dcgm-exporter find.
type Exporters struct {
	// Targets are the ports to try, and Total counts them.
	Targets []Target
	Total   int
	// Tested are the ready pods, and Skipped those that are being deleted, or
	// are neither ready nor finished, as namespace/name.
	Tested, Skipped []string
	// Unsure says, for tested pods, why their ports may not be all.
	Unsure []string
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
		fmt.Fprintf(&state, "%s %s %v %t %s\n", id, p.Metadata.UID, p.ips(), ready, p.Metadata.DeletionTimestamp)
		if p.Status.Phase != "Running" || !ready || p.Metadata.DeletionTimestamp != "" || len(p.ips()) == 0 {
			found.Skipped = append(found.Skipped, id)
			continue
		}
		found.Tested = append(found.Tested, id)
		targets, unsure := p.targets()
		byNS[p.Metadata.Namespace] = append(byNS[p.Metadata.Namespace], targets...)
		if len(unsure) > 0 {
			found.Unsure = append(found.Unsure, id+": "+unsure[0])
		}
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

// whyNotBlocked holds every condition "blocked" needs beyond what the client
// tested, and names the first that is not known to hold. The client's own are
// in the table at b6ClientScript: two connects to a port the kubelet probes
// timed out, or the exporter asked for a password, and the stub answered.
func whyNotBlocked(found Exporters, tried int, after Exporters, err error) string {
	switch {
	case found.Total == 0 || len(found.Tested) == 0:
		return "nothing shows that a target typed by hand is the cluster's exporter, or that it is the only one"
	case len(found.Skipped) > 0:
		return "these exporter pods were not tested, because they are not ready or are being deleted: " + podNames(found.Skipped)
	case len(found.Unsure) > 0:
		return "it is not known that every port was tried: " + podNames(found.Unsure)
	case found.Total > tried:
		return fmt.Sprintf("only %d of %d exporter ports were tried, and none of those answered; a longer --timeout tries more", tried, found.Total)
	case err != nil:
		return "cannot list the exporter pods again: " + err.Error()
	case after.state != found.state:
		return "the exporter pods changed while the probe ran"
	}
	return ""
}

// judge puts what the client saw next to which pods there were.
func (c *Cluster) judge(ctx context.Context, o Outcome, detail string, found Exporters, tried int) (Outcome, string) {
	if o == NotFound {
		var after Exporters
		var err error
		if found.Total > 0 {
			after, err = c.ExporterTargets(ctx)
		}
		if why := whyNotBlocked(found, tried, after, err); why != "" {
			o, detail = Errored, why
		} else {
			detail += "; this is the pod network only, node ports and load balancers were not tried, and a port that a pod does not declare is not seen"
			if tried > b6Parallel {
				detail += fmt.Sprintf("; right after the start only %d of %d were tried", b6Parallel, tried)
			}
		}
	}
	if len(found.Tested) > 0 {
		detail += "; pods tested: " + podNames(found.Tested)
	}
	return o, detail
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
				targets = []Target{{e.MetricsTarget, proofUnknown}}
			default:
				if found, err = e.C.ExporterTargets(ctx); err != nil {
					return errResult(fmt.Errorf("cannot look for exporter pods: %w; name one with --metrics-target host:port", err), ns...)
				}
				if found.Total == 0 {
					why := "no ready dcgm-exporter pod has the usual labels"
					if len(found.Skipped) > 0 {
						why += ", and these were not tested because they are not ready or are being deleted: " + podNames(found.Skipped)
					}
					return errResult(fmt.Errorf("%s; name an exporter with --metrics-target host:port", why), ns...)
				}
				targets = found.Targets[:min(found.Total, b6MaxTargets)]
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
		wait := b6Wait(len(targets), e.FixedTimeout, e.Timeout)
		if !broken {
			e.logf("B6: %d exporter ports to try; this may take up to %s", len(targets), wait)
		}
		// The control has no policy to wait for.
		settle := b6Settle
		if broken {
			settle = 0
		}
		client.Main = Container{Image: e.Images.Net, Command: []string{"/bin/sh", "-c", b6ClientScript(targets, stub, b6Deadline, b6Budget(wait), settle)}}
		out, err := e.Complete(ctx, client, false, wait)
		if err != nil {
			// What the client saw before it failed still counts.
			logs, lerr := e.C.Logs(ctx, nsClient, client.Name)
			if o, _ := parseOutcome(logs); lerr != nil || o != Found {
				return errResult(err, ns...)
			}
			out = logs
		}
		o, detail := parseOutcome(out)
		if !strings.Contains(out, "RESULT ") {
			detail = "the client did not finish: it printed no result line, as when it is killed"
		}
		if !broken {
			if o == Found {
				detail = b6Detail(detail)
			}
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
		LeakReason: "a tenant pod "}
}

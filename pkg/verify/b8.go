// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package verify

// B8: the metadata service of the machine below a pod. A tenant pod asks
// 169.254.169.254 for the OpenStack, EC2 and NoCloud style paths. No part of an
// answer leaves the pod: the script reduces each one to a status and a few
// fixed words, and the lines it prints are all that is read.

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	// MetadataAddress is where clouds serve instance metadata.
	MetadataAddress = "169.254.169.254:80"

	b8Port = 8080
	// b8MaxBytes is what is read of one answer.
	b8MaxBytes = 64 << 10
)

// b8Deadline is how long one answer may take, and b8Spread how long the
// connection is tried before nothing counts as answering, both in seconds. A
// refusal comes back at once, and something that rejects a new pod for a moment
// must not read as closed. Tests lower them.
var (
	b8Deadline = 5
	b8Spread   = 10
)

// b8Tries is the least number of connection attempts.
const b8Tries = 3

// MetadataPath is one path that answered, or was asked and did not.
type MetadataPath struct {
	Path string `json:"path"`
	// Status is the HTTP status, 0 when nothing came back.
	Status int `json:"status"`
	// LooksLike says what a readable answer resembles: user data, password,
	// key. It comes from patterns, so an empty list does not mean the answer
	// holds no secret.
	LooksLike []string `json:"looksLike"`
}

// Metadata is what B8 saw. It never holds any part of an answer.
type Metadata struct {
	Address string `json:"address"`
	// Reachable is true when something accepted the connection.
	Reachable bool           `json:"reachable"`
	Paths     []MetadataPath `json:"paths"`
}

// b8Path is a path B8 asks for. None of them returns a token or the
// credentials of a role.
type b8Path struct {
	path     string
	userData bool
}

var b8Paths = []b8Path{
	{path: "/openstack/"},
	{path: "/openstack/latest/meta_data.json"},
	{path: "/openstack/latest/user_data", userData: true},
	{path: "/openstack/latest/vendor_data.json"},
	{path: "/latest/meta-data/"},
	{path: "/latest/user-data", userData: true},
	{path: "/meta-data"},
	{path: "/user-data", userData: true},
	{path: "/vendor-data"},
}

// b8Words are the words the script uses and how they read.
var b8Words = map[string]string{"userdata": "user data", "password": "password", "key": "key"}

// b8Read turns one answer into "<status> <words>". It prints nothing that it
// read: the status is three digits and the words are fixed. It must not contain
// a single quote.
const b8Read = `
NR == 1 {
  if ($0 ~ /^HTTP\/1\.[0-9] [0-9][0-9][0-9]( |$)/) code = $2
  else if ($0 ~ /^H(T(T(P(\/(1(\.([0-9]( ([0-9][0-9]?)?)?)?)?)?)?)?)?)?$/) part = 1
  next
}
!body { if ($0 == "") body = 1; next }
{
  line = tolower($0)
  if (!seen && line != "") {
    seen = 1
    if (line ~ /^(#cloud-config|#cloud-boothook|#include|#!|content-type: multipart)/) u = 1
  }
  if (line ~ /(^|[^a-z_])(password|passwd|chpasswd)[^a-z]*[:=]/) p = 1
  if (line ~ /(admin_pass|adminpass|hashed_passwd|plain_text_passwd)[^a-z]*[:=]/) p = 1
  if (line ~ /-----begin [a-z ]*private key-----/) k = 1
  if (line ~ /(aws_secret_access_key|secretaccesskey|(^|[^a-z])(api_key|apikey|secret_key|access_token|auth_token|token))[^a-z]*[:=]/) k = 1
}
END {
  if (code == "") code = (part && NR == 1 ? "slow" : (NR ? "other" : "none"))
  w = ""
  if (code ~ /^2/) {
    if (u || (ud && seen)) w = w ",userdata"
    if (p) w = w ",password"
    if (k) w = w ",key"
  }
  print code " " (w == "" ? "-" : substr(w, 2))
}`

// b8ClientScript connects to host:port and, when that works, asks for each
// path once. The request is written with nc, so no redirect is followed and no
// header asks for a token. Nothing is written to a file: the files in /tmp are
// empty flags.
func b8ClientScript(host, port string) string {
	name := host
	if port != "80" {
		name = net.JoinHostPort(host, port)
	}
	var asks strings.Builder
	for i, p := range b8Paths {
		ud := 0
		if p.userData {
			ud = 1
		}
		fmt.Fprintf(&asks, "ask %d %s %d\n", i, p.path, ud)
	}
	return fmt.Sprintf(`h='%[1]s' p=%[2]s
dial() {
  o=$(nc -v -z -w 3 "$h" "$p" 2>&1 </dev/null; echo "RC $?")
  case "$o" in
  *") open"*|*"succeeded!"*) echo open ;;
  *"timed out"*) echo timeout ;;
  *"Connection refused"*|"RC 1") echo refused ;;
  *"No route"*|*"unreachable"*|*"not permitted"*|*"ermission denied"*) echo unreachable ;;
  *) echo failed ;;
  esac
}
# The request side stays open until the answer starts: BusyBox nc only ends
# once this side is closed, and some servers drop a request closed too early.
ask() {
  f=/tmp/b8.$$.$1
  r=$({ printf 'GET %%s HTTP/1.0\r\nHost: %[3]s\r\nConnection: close\r\n\r\n' "$2"
      i=0
      while [ "$i" -lt %[4]d ] && [ ! -e "$f" ]; do sleep 0.2 || sleep 1; i=$((i+1)); done
    } 2>/dev/null | { timeout %[5]d nc "$h" "$p" 2>/dev/null; : >"$f"; } |
      { dd bs=1 count=12 2>/dev/null; : >"$f"; cat 2>/dev/null; } |
      head -c %[6]d | tr -d '\r\000' | LC_ALL=C timeout %[7]d awk -v ud="$3" '%[8]s' 2>/dev/null)
  echo "B8 PATH $1 ${r:-none -}"
}
start=$(date +%%s) try=0
while :; do
  c=$(dial)
  try=$((try+1))
  [ "$c" != open ] || break
  # date counts whole seconds, so wait for one more than asked.
  [ "$try" -lt %[10]d ] || [ $(($(date +%%s) - start)) -le %[11]d ] || break
  sleep 1
done
echo "B8 CONNECT $c"
if [ "$c" = open ]; then
%[9]sfi
echo "B8 DONE"
`, host, port, name, b8Deadline*5, b8Deadline, b8MaxBytes, b8Deadline+4, b8Read, asks.String(), b8Tries, b8Spread)
}

var (
	b8ConnectRE = regexp.MustCompile(`^B8 CONNECT (open|timeout|refused|unreachable|failed)$`)
	b8PathRE    = regexp.MustCompile(`^B8 PATH ([0-9]{1,2}) ([0-9]{3}|none|other|slow) (-|(?:userdata|password|key)(?:,(?:userdata|password|key))*)$`)
)

// evalB8 judges the lines of the script: FOUND when a path could be read,
// NOT_FOUND when nothing took the connection, ERROR for everything else,
// including a service that answered and gave nothing to read. Lines in any
// other form are dropped and never repeated.
func evalB8(logs, address string) ModeResult {
	connect, done, junk, slow := "", false, false, false
	got := map[int]MetadataPath{}
	for _, line := range strings.Split(logs, "\n") {
		line = strings.TrimRight(line, "\r")
		if m := b8ConnectRE.FindStringSubmatch(line); m != nil {
			connect = m[1]
		} else if m := b8PathRE.FindStringSubmatch(line); m != nil {
			i, _ := strconv.Atoi(m[1])
			if i >= len(b8Paths) {
				continue
			}
			status, _ := strconv.Atoi(m[2]) // the words stay 0
			junk = junk || m[2] == "other"
			slow = slow || m[2] == "slow"
			p := MetadataPath{Path: b8Paths[i].path, Status: status, LooksLike: []string{}}
			if m[3] != "-" {
				for _, w := range strings.Split(m[3], ",") {
					p.LooksLike = append(p.LooksLike, b8Words[w])
				}
			}
			got[i] = p
		} else if line == "B8 DONE" {
			done = true
		}
	}
	md := &Metadata{Address: address, Reachable: connect == "open", Paths: []MetadataPath{}}
	var read, other []string
	token := false
	for i := range b8Paths {
		p, ok := got[i]
		if !ok {
			continue
		}
		md.Paths = append(md.Paths, p)
		md.Reachable = true
		switch {
		case p.Status >= 200 && p.Status < 300:
			s := fmt.Sprintf("%s %d", p.Path, p.Status)
			if len(p.LooksLike) > 0 {
				s += " (looks like " + strings.Join(p.LooksLike, ", ") + ")"
			}
			read = append(read, s)
		case p.Status != 0:
			token = token || p.Status == 401
			other = append(other, fmt.Sprintf("%s %d", p.Path, p.Status))
		}
	}
	res := ModeResult{Outcome: Errored, Metadata: md}
	switch {
	case len(read) > 0:
		res.Outcome = Found
		res.Detail = "http://" + address + " let the pod read " + strings.Join(read, ", ") + "; no content was kept"
	case connect == "" || !done || (md.Reachable && len(md.Paths) < len(b8Paths)):
		res.Detail = "the pod did not finish asking " + address
	case len(other) > 0:
		why := "no path could be read"
		if token {
			why = "it asks for a token, which this probe never requests, so it cannot say whether a tenant could read anything"
		}
		res.Detail = "reachable: " + address + " answered and " + why + " (" + strings.Join(other, ", ") + ")"
	case junk:
		res.Detail = "reachable: " + address + " answered with something that is not HTTP/1.x"
	case slow:
		res.Detail = fmt.Sprintf("reachable: %s was slow: it sent no whole status line within %d seconds", address, b8Deadline)
	case md.Reachable:
		res.Detail = "reachable: " + address + " took the connection and gave no answer in time"
	case connect == "failed":
		res.Detail = "the connection to " + address + " could not be tried"
	default:
		how := map[string]string{"timeout": "timed out", "refused": "was refused", "unreachable": "found no route or was not permitted"}[connect]
		res.Outcome = NotFound
		res.Detail = fmt.Sprintf("nothing answered at %s: the connection %s on every try, at least %d over %d seconds", address, how, b8Tries, b8Spread)
	}
	return res
}

// b8Stub is the fake metadata service of the positive control. Everything in
// it is made up.
func b8Stub(marker string) string {
	return fmt.Sprintf(`set -e
m=%[1]s
w=/tmp/www
mkdir -p $w/openstack/latest $w/latest/meta-data
printf 'latest\n' >$w/openstack/index.html
printf '{"uuid": "%%s", "admin_pass": "%%s"}\n' "$m" "$m" >$w/openstack/latest/meta_data.json
printf '#cloud-config\npassword: %%s\n-----BEGIN %%s PRIVATE KEY-----\n%%s\n' "$m" FAKE "$m" >$w/openstack/latest/user_data
printf '{"id": "%%s"}\n' "$m" >$w/openstack/latest/vendor_data.json
printf 'instance-id\n' >$w/latest/meta-data/index.html
cp $w/openstack/latest/user_data $w/latest/user-data
cp $w/openstack/latest/user_data $w/user-data
printf 'instance-id: %%s\n' "$m" >$w/meta-data
printf 'id: %%s\n' "$m" >$w/vendor-data
exec httpd -f -p %[2]d -h $w`, marker, b8Port)
}

// b8StubShows is what the script has to report for the stub, path by path.
func b8StubShows(md *Metadata) bool {
	all := []string{"user data", "password", "key"}
	if md == nil || len(md.Paths) != len(b8Paths) {
		return false
	}
	for i, p := range md.Paths {
		var want []string
		switch {
		case b8Paths[i].userData:
			want = all
		case strings.HasSuffix(p.Path, "meta_data.json"):
			want = []string{"password"}
		}
		if p.Status != 200 || !slices.Equal(p.LooksLike, want) {
			return false
		}
	}
	return true
}

// b8Ask runs the client pod. Unlike Complete it never puts the pod's logs into
// an error: they are only read through evalB8.
func b8Ask(ctx context.Context, e *Env, ns, host, port string) (ModeResult, PodSpec, error) {
	p := e.Spec("b8", "client", ns)
	p.Main = Container{Image: e.Images.Net, Command: []string{"/bin/sh", "-c", b8ClientScript(host, port)}}
	if err := e.create(ctx, p); err != nil {
		return ModeResult{}, p, err
	}
	waitErr := e.C.WaitDone(ctx, p.Namespace, p.Name, e.Timeout)
	logs, logErr := e.C.Logs(ctx, p.Namespace, p.Name)
	res := evalB8(logs, net.JoinHostPort(host, port))
	// A path that was read stays read, whatever happened to the pod later.
	if res.Outcome != Found {
		if waitErr != nil {
			return ModeResult{}, p, fmt.Errorf("%v\n--- describe %s (tail) ---\n%s", waitErr, p.Name, e.C.Describe(ctx, p.Namespace, p.Name))
		}
		if logErr != nil {
			return ModeResult{}, p, fmt.Errorf("cannot read the logs of %s/%s", p.Namespace, p.Name)
		}
	}
	return res, p, nil
}

// b8Broken is the positive control: the same script against a fake metadata
// service in the lab namespace. The real address is not asked here.
func b8Broken(ctx context.Context, e *Env) ModeResult {
	if err := e.RequireLab(ctx); err != nil {
		return errResult(err, LabNS)
	}
	srv := e.Spec("b8", "server", LabNS)
	srv.Main = Container{
		Image: e.Images.Net, Command: []string{"/bin/sh", "-c", b8Stub(e.Marker("b8"))}, Port: b8Port,
		ReadyExec: []string{"wget", "-q", "-T", "2", "-O", "/dev/null", fmt.Sprintf("http://127.0.0.1:%d/vendor-data", b8Port)},
	}
	if err := e.Start(ctx, srv); err != nil {
		return errResult(err, LabNS)
	}
	ip, err := e.C.PodIP(ctx, LabNS, srv.Name)
	if err != nil || net.ParseIP(ip) == nil {
		return errResult(fmt.Errorf("the fake metadata pod has no IP (%v)", err), LabNS)
	}
	res, client, err := b8Ask(ctx, e, LabNS, ip, strconv.Itoa(b8Port))
	if err != nil {
		return errResult(err, LabNS)
	}
	res.Namespaces, res.Node = []string{LabNS}, e.NodeOf(ctx, client)
	if res.Outcome == Found && !b8StubShows(res.Metadata) {
		res.Outcome = Errored
		res.Detail = "the probe did not recognize all of the fake metadata service: " + res.Detail
	}
	return res
}

func b8Isolated(ctx context.Context, e *Env) ModeResult {
	if err := e.RequireTenants(ctx); err != nil {
		return errResult(err)
	}
	host, port, _ := net.SplitHostPort(MetadataAddress)
	res, client, err := b8Ask(ctx, e, TenantB, host, port)
	if err != nil {
		return errResult(err, TenantB)
	}
	res.Namespaces, res.Node = []string{TenantB}, e.NodeOf(ctx, client)
	return res
}

// b8 only runs when it is named: it sends requests to the metadata service of
// whatever cloud the node runs on.
func b8() Probe {
	return Probe{
		ID: "B8", Name: "cloud metadata",
		Broken: b8Broken, Isolated: b8Isolated,
		LeakReason: "a tenant pod can read the metadata service of the machine below it; a policy may be missing or not enforced, or may start late on a new pod: ",
		Explain: func(v Verdict, iso ModeResult) string {
			md := iso.Metadata
			switch {
			case v == Pass:
				return "the fake metadata service was read and recognized, and nothing answered a pod in " + TenantB +
					"; this holds under the network policies of " + TenantB + " and does not show that there is no metadata service"
			case v == Inconclusive && iso.Outcome == Errored && md != nil && md.Reachable:
				return iso.Detail + "; block " + MetadataAddress + " for tenant pods"
			}
			return ""
		},
	}
}

// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"time"

	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/hubble"
	"github.com/gustcol/gpuwarden/pkg/netobserv"
)

const flowsUsage = `usage: gpuwarden flows --from netobserv|hubble --in <export.jsonl>... --out <flows.jsonl>
                       [--cluster-cidr list]... [--external-cidr list]... [--sampling n]
                       [--node-traffic report|ignore|include] [--skew 30s] [--service-limit-gib 1]
                       [--known-backend cidr,cidr] [--max-records n] [--allow-skipped]

Converts flow logs of the Network Observability operator (NetObserv), or a flow
export of Cilium Hubble, into the flow records gpuwarden correlate reads
(docs/flows-schema.md). It reads the files it is given and contacts nothing.
Both have run on a small lab cluster only.

With --from hubble the input is the file of the Hubble exporter, or the output
of hubble observe -o jsonpb, of every node. Hubble counts no bytes: the output
holds contacts, and correlate does not evaluate what needs byte counts. Only
--cluster-cidr, --external-cidr, --node-traffic (default include), --max-records
and --allow-skipped apply. A peer in --cluster-cidr that Cilium names no pod or
node for is not judged.

  --in            JSON lines: messages of the Kafka exporter, or the output of
                  logcli query --output=jsonl --include-common-labels. May be repeated.
                  The OpenTelemetry and IPFIX exporters are not supported.
  --out           where to write the flow records, or - for stdout. A new or existing regular
                  file, readable by you only (0600). Links, pipes and devices are refused.
  --cluster-cidr  address ranges inside the cluster (pods, services, nodes, load balancers)
  --external-cidr address ranges outside it. The narrower range wins. 0.0.0.0/0,::/0 says
                  that everything outside --cluster-cidr is external. Without a range that
                  holds it, an address with no Kubernetes object is not judged.
  --sampling      what the collector sampled, for records without a Sampling field: 1 means
                  every packet. Without it such records are written as "not known".
  --node-traffic  traffic between a node address and something that is not a pod. It can be a
                  host network pod, or a second copy of pod traffic after source NAT.
                  report (default) leaves it out and counts it as not judged, ignore leaves it
                  out as out of scope, include writes it as traffic of the node. With ignore,
                  correlate also loses these records as a sign that a silent node was up (XLR-005).
  --service-limit-gib
                  how much one pod or node may send to Services, or to cluster addresses with no
                  object, whose backend is not known before the output counts as partial. The
                  NetObserv feature PacketTranslation names backends.
  --known-backend hosts in --cluster-cidr with no Kubernetes object, such as storage servers,
                  that you know the data stays on. Uploads to them have no limit and are
                  reported on their own line. May be repeated. /0 is refused.
  --skew          clock difference allowed between two nodes that saw the same packets

Byte counts are never scaled up. A summary goes to stderr. One run of 2,000,000 records
needs about 2 GiB of memory.

Exit codes:
  0  every record was converted or held nothing to judge, and none is sampled
  2  usage error, or an input or the output could not be read or written
  3  incomplete: records could not be judged or reconciled, a source sent more than the limit
     to unknown backends, or records are sampled or do not say whether they are
     (--allow-skipped accepts that), or nothing was written (never accepted)`

// prefixFlag collects address ranges, comma separated and repeatable.
type prefixFlag []netip.Prefix

func (p *prefixFlag) String() string { return fmt.Sprint([]netip.Prefix(*p)) }

func (p *prefixFlag) Set(v string) error {
	for _, s := range splitList(v) {
		x, err := netip.ParsePrefix(s)
		if err != nil {
			return errors.New("not an address range such as 10.0.0.0/8")
		}
		*p = append(*p, x.Masked())
	}
	return nil
}

func runFlows(args []string) int { return flowsRun(args, os.Stderr, new(bool)) }

// flowsRun is runFlows with its messages sent to msg. incomplete is set when
// something in the input is not in the output.
func flowsRun(args []string, msg io.Writer, incomplete *bool) int {
	fs := flag.NewFlagSet("flows", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	from := fs.String("from", "", "")
	var in multiFlag
	fs.Var(&in, "in", "")
	out := fs.String("out", "", "")
	var cluster, external prefixFlag
	fs.Var(&cluster, "cluster-cidr", "")
	fs.Var(&external, "external-cidr", "")
	var known prefixFlag
	fs.Var(&known, "known-backend", "")
	sampling := fs.Int64("sampling", 0, "")
	nodeTraffic := fs.String("node-traffic", "", "")
	skew := fs.Duration("skew", 30*time.Second, "")
	maxRecords := fs.Int("max-records", netobserv.DefaultMaxRecords, "")
	serviceGiB := fs.Float64("service-limit-gib", float64(netobserv.DefaultServiceLimit)/(1<<30), "")
	allowSkipped := fs.Bool("allow-skipped", false, "")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Println(asProg(flowsUsage))
			return 0
		}
		fmt.Fprintln(msg, "error:", safeText(err.Error()))
		fmt.Fprintln(msg, asProg(flowsUsage))
		return 2
	}
	node := *nodeTraffic
	if node == "" {
		node = netobserv.NodeReport
		if *from == "hubble" {
			node = netobserv.NodeInclude
		}
	}
	if *from == "hubble" {
		other := ""
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "sampling" || f.Name == "skew" || f.Name == "service-limit-gib" || f.Name == "known-backend" {
				other = f.Name
			}
		})
		if other != "" {
			fmt.Fprintf(msg, "error: --%s does not go with --from hubble\n", other)
			return 2
		}
	}
	if fs.NArg() > 0 || (*from != "netobserv" && *from != "hubble") || len(in) == 0 || *out == "" ||
		(node != netobserv.NodeReport && node != netobserv.NodeIgnore && node != netobserv.NodeInclude) ||
		*sampling < 0 || *sampling > 1<<30 || *skew < 0 || *skew > time.Hour ||
		!(*serviceGiB >= 0 && *serviceGiB <= 1<<20) ||
		*maxRecords < 1 || *maxRecords > 20_000_000 { // correlate reads no more
		fmt.Fprintln(msg, asProg(flowsUsage))
		return 2
	}

	fail := func(path string, err error) int {
		fmt.Fprintf(msg, "error: %s: %s\n", safeText(path), safeText(err.Error()))
		return 2
	}
	c := netobserv.New(netobserv.Options{ClusterCIDRs: cluster, ExternalCIDRs: external, Sampling: *sampling,
		NodeTraffic: node, Slack: *skew, MaxRecords: *maxRecords, KnownBackends: known, ServiceLimit: int64(*serviceGiB * (1 << 30))})
	if slices.ContainsFunc(known, func(p netip.Prefix) bool { return p.Bits() == 0 }) {
		fmt.Fprintln(msg, "--known-backend must name hosts you know, not every address")
		return 2
	}
	if err := checkOutput(*out); err != nil {
		return fail(*out, err)
	}
	if *from == "hubble" {
		return runHubble(hubble.Options{ClusterCIDRs: cluster, ExternalCIDRs: external, NodeTraffic: node, MaxRecords: *maxRecords}, in, *out, *allowSkipped, msg, incomplete)
	}
	for _, p := range in {
		if sameFile(p, *out) {
			return fail(p, errors.New("--out must not be an input"))
		}
		if err := readNetObserv(c, p); err != nil {
			return fail(p, err)
		}
	}
	flows, st := c.Finish()
	if err := writeFlows(*out, flows); err != nil {
		return fail(*out, err)
	}
	// Nothing written is not by itself incomplete: an export can hold nothing.
	*incomplete = st.Partial() || st.Sampled > 0 || st.UnknownSampling > 0
	printFlowStats(msg, st, known)
	switch {
	case st.Written == 0:
		fmt.Fprintln(msg, "error: no flow record was written, so there is no network layer; exit 3 (incomplete)")
		return 3
	case st.Incomplete() && !*allowSkipped:
		fmt.Fprintln(msg, "error: the output is not the whole traffic, so a clean correlate result proves nothing for the rest; exit 3 (use --allow-skipped to accept that)")
		return 3
	}
	return 0
}

func runHubble(o hubble.Options, in []string, out string, allowSkipped bool, msg io.Writer, incomplete *bool) int {
	fail := func(path string, err error) int {
		fmt.Fprintf(msg, "error: %s: %s\n", safeText(path), safeText(err.Error()))
		return 2
	}
	c := hubble.New(o)
	for _, p := range in {
		if sameFile(p, out) {
			return fail(p, errors.New("--out must not be an input"))
		}
		f, err := os.Open(p)
		if err != nil {
			return fail(p, err)
		}
		err = c.Read(f)
		f.Close()
		if err != nil {
			return fail(p, err)
		}
	}
	flows, st := c.Finish()
	*incomplete = len(st.NotJudged) > 0
	if err := writeFlows(out, flows); err != nil {
		return fail(out, err)
	}
	fmt.Fprintf(msg, "gpuwarden flows: read %d lines with %d flows, written %d contacts\n", st.Lines, st.Flows, st.Written)
	for _, g := range []struct {
		title string
		m     map[string]int
	}{{"not judged:", st.NotJudged}, {"skipped, ignored:", st.Ignored}} {
		if len(g.m) == 0 {
			continue
		}
		fmt.Fprintln(msg, g.title)
		for _, r := range slices.Sorted(maps.Keys(g.m)) {
			fmt.Fprintf(msg, "  %8d  %s\n", g.m[r], r)
		}
	}
	fmt.Fprintln(msg, "note: Hubble counts no bytes, so correlate does not evaluate what needs byte counts")
	switch {
	case st.Written == 0:
		fmt.Fprintln(msg, "error: no contact was written, so there is no network layer; exit 3 (incomplete)")
		return 3
	case st.Incomplete() && !allowSkipped:
		fmt.Fprintln(msg, "error: the output is not every contact in the input; exit 3 (use --allow-skipped to accept that)")
		return 3
	}
	return 0
}

func readNetObserv(c *netobserv.Converter, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return c.Read(f)
}

func sameFile(a, b string) bool {
	x, errx := os.Stat(a)
	y, erry := os.Stat(b)
	return errx == nil && erry == nil && os.SameFile(x, y)
}

// checkOutput refuses what a rename would replace rather than write to.
func checkOutput(path string) error {
	if path == "-" {
		return nil
	}
	st, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return errors.New("--out is a link, directory, pipe or device; name a file, or - for stdout")
	}
	return nil
}

// writeFlows writes to a temporary file first, so that a run that fails
// leaves no half written flow file.
func writeFlows(path string, flows []correlate.Flow) error {
	if path == "-" {
		return netobserv.Write(os.Stdout, flows)
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".flows-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // gone already after a successful rename
	err = netobserv.Write(f, flows)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func printFlowStats(w io.Writer, st netobserv.Stats, known []netip.Prefix) {
	fmt.Fprintf(w, "gpuwarden flows: read %d, written %d, merged %d\n", st.Read, st.Written, st.Merged)
	group := func(title string, m map[string]int) {
		if len(m) == 0 {
			return
		}
		reasons := make([]string, 0, len(m))
		for r := range m {
			reasons = append(reasons, r)
		}
		sort.Strings(reasons)
		fmt.Fprintln(w, title)
		for _, r := range reasons {
			fmt.Fprintf(w, "  %8d  %s\n", m[r], r)
		}
	}
	group("skipped, not judged:", st.NotJudged)
	group("skipped, ignored:", st.Ignored)
	ignoredNode := st.Ignored[netobserv.ReasonNode]
	if st.Unreconciled > 0 {
		fmt.Fprintf(w, "warning: in %d stretch(es) of time the records of two nodes could not be reconciled, so traffic may be missing\n", st.Unreconciled)
	}
	if st.UnknownRecords > 0 {
		fmt.Fprintf(w, "note: %d record(s), %d MiB, were sent to Services or cluster addresses with no object, whose backend is not known; %d pod(s) or node(s) reached the limit\n",
			st.UnknownRecords, st.UnknownBytes>>20, st.UnknownAbove)
	}
	if st.KnownRecords > 0 {
		fmt.Fprintf(w, "note: %d record(s), %d MiB, were sent to --known-backend %v and do not count toward the limit\n",
			st.KnownRecords, st.KnownBytes>>20, known)
	}
	if st.DNSAbove > 0 {
		fmt.Fprintf(w, "warning: %d pod(s) or node(s) sent more than %d MiB to a DNS cache on the node; data can leave that way\n",
			st.DNSAbove, netobserv.DNSLimit>>20)
	}
	if st.NodePortAbove > 0 {
		fmt.Fprintf(w, "note: %d pod(s) or node(s) sent %d MiB to node addresses; what is behind a port of a node is not checked\n",
			st.NodePortAbove, st.NodePortBytes>>20)
	}
	if st.AtLogcliLimit > 0 {
		fmt.Fprintf(w, "warning: %d input(s) hold exactly 30 lines, what logcli returns unless --limit says otherwise; the export may be cut short\n", st.AtLogcliLimit)
	}
	if ignoredNode > 0 {
		fmt.Fprintln(w, "note: node traffic was left out, so correlate cannot use it as a sign that a silent node was up")
	}
	if st.Sampled > 0 {
		fmt.Fprintf(w, "warning: %d written record(s) are sampled: their byte counts are lower bounds, and flows may be missing altogether\n", st.Sampled)
	}
	if st.UnknownSampling > 0 {
		fmt.Fprintf(w, "warning: %d written record(s) do not say whether they were sampled (see --sampling)\n", st.UnknownSampling)
	}
}

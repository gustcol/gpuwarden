// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

const cacheTestNamespaces = `
apiVersion: v1
kind: Namespace
metadata: {name: serving}
---
apiVersion: v1
kind: Namespace
metadata: {name: team-a, labels: {inference: "yes"}}
---
apiVersion: v1
kind: Namespace
metadata: {name: team-b, labels: {inference: "yes"}}
`

func cacheServer(ns, image, args string) string {
	return `---
apiVersion: apps/v1
kind: Deployment
metadata: {name: llm, namespace: ` + ns + `}
spec:
  template:
    metadata: {labels: {app: llm}}
    spec:
      containers:
      - name: server
        image: ` + image + `
        args: [` + args + `]
`
}

func cachePolicy(ns, from string) string {
	return `---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: callers, namespace: ` + ns + `}
spec:
  podSelector: {matchLabels: {app: llm}}
  ingress:
  - from: ` + from + `
`
}

const (
	bothTeams = `[{namespaceSelector: {matchLabels: {inference: "yes"}}}]`
	teamA     = `[{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: team-a}}}]`
	everybody = `[{namespaceSelector: {}}]`
	vllmNew   = "vllm/vllm-openai:v0.36.0"
	vllmArgs  = `"--model", "m", "--api-key", "k"`
)

func TestSharedPromptCache(t *testing.T) {
	const both = "serving"
	platform := rules.Options{Platform: rules.PlatformKubernetes, PlatformNamespaces: []string{"serving"}}
	// affected is the namespace of the finding, one for each server.
	for name, c := range map[string]struct {
		input    string
		affected string
		note     string
	}{
		"two tenants named":       {cacheServer("serving", vllmNew, vllmArgs) + cachePolicy("serving", bothTeams), both, ""},
		"one tenant named":        {cacheServer("serving", vllmNew, vllmArgs) + cachePolicy("serving", teamA), "", ""},
		"whole cluster":           {cacheServer("serving", vllmNew, vllmArgs) + cachePolicy("serving", everybody), "", "no NetworkPolicy names"},
		"no policy":               {cacheServer("serving", vllmNew, vllmArgs), "", "no NetworkPolicy names"},
		"cache off":               {cacheServer("serving", vllmNew, vllmArgs+`, "--no-enable-prefix-caching"`) + cachePolicy("serving", bothTeams), "", ""},
		"old release":             {cacheServer("serving", "vllm/vllm-openai:v0.6.0", vllmArgs) + cachePolicy("serving", bothTeams), "", ""},
		"latest":                  {cacheServer("serving", "vllm/vllm-openai:latest", vllmArgs) + cachePolicy("serving", bothTeams), "", "may be on"},
		"custom image":            {cacheServer("serving", "registry.example.com/llm:v0.36.0", `"vllm", "serve", "m"`) + cachePolicy("serving", bothTeams), "", "may be on"},
		"config file":             {cacheServer("serving", vllmNew, vllmArgs+`, "--config", "/c.yaml"`) + cachePolicy("serving", bothTeams), "", "may be on"},
		"flag on a custom image":  {cacheServer("serving", "registry.example.com/llm:1", `"vllm", "serve", "m", "--enable-prefix-caching"`) + cachePolicy("serving", bothTeams), both, ""},
		"another project's image": {cacheServer("serving", "lmsysorg/sglang:v0.5.21", `"vllm", "serve", "m"`) + cachePolicy("serving", bothTeams), "", "may be on"},
		"sglang":                  {cacheServer("serving", "lmsysorg/sglang:v0.5.21", `"python", "-m", "sglang.launch_server", "--host", "0.0.0.0"`) + cachePolicy("serving", bothTeams), both, ""},
		"sglang cache off":        {cacheServer("serving", "lmsysorg/sglang:v0.5.21", `"python", "-m", "sglang.launch_server", "--host", "0.0.0.0", "--disable-radix-cache"`) + cachePolicy("serving", bothTeams), "", ""},
		"loopback":                {cacheServer("serving", vllmNew, vllmArgs+`, "--host", "127.0.0.1"`) + cachePolicy("serving", bothTeams), "", ""},
		"owner and one other":     {cacheServer("team-b", vllmNew, vllmArgs) + cachePolicy("team-b", teamA), "team-b", ""},
		"owner alone":             {cacheServer("team-a", vllmNew, vllmArgs) + cachePolicy("team-a", teamA), "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			out := scanText(t, platform, cacheTestNamespaces, c.input)
			var got []string
			for _, f := range out.Findings {
				if f.RuleID == "GPW-092" {
					got = append(got, cmp.Or(f.AffectedNamespace, f.Namespace))
				}
			}
			slices.Sort(got)
			if affected := strings.Join(got, " "); affected != c.affected {
				t.Fatalf("affected: %q, want %q", affected, c.affected)
			}
			var notes []string
			for _, s := range out.Skips {
				if s.RuleID == "GPW-092" {
					notes = append(notes, s.Detail)
				}
			}
			if all := strings.Join(notes, "\n"); c.note == "" && all != "" || !strings.Contains(all, c.note) {
				t.Fatalf("notes: %q, want %q", all, c.note)
			}
		})
	}
}

// Where GPW-066 has a finding it speaks alone, with the cache in its message
// and the fingerprint it had.
func TestSharedPromptCacheInOpenServer(t *testing.T) {
	open := func(args string) rules.Finding {
		out := scanText(t, k8s, cacheTestNamespaces, cacheServer("team-b", vllmNew, args),
			cachePolicy("team-b", `[{namespaceSelector: {}}, {namespaceSelector: {matchLabels: {inference: "yes"}}}]`))
		var got []rules.Finding
		for _, f := range out.Findings {
			if f.RuleID == "GPW-066" || f.RuleID == "GPW-092" {
				got = append(got, f)
			}
		}
		if len(got) != 1 || got[0].RuleID != "GPW-066" {
			t.Fatalf("findings: %v, want GPW-066 alone", got)
		}
		// GPW-092 says so and does not pass.
		notes := ""
		for _, s := range out.Skips {
			if s.RuleID == "GPW-092" {
				notes += s.Detail
			}
		}
		if on := !strings.Contains(args, "--no-enable"); on != strings.Contains(notes, "GPW-066 reports it") {
			t.Errorf("%s: notes %q", args, notes)
		}
		return got[0]
	}
	on, off := open(`"--model", "m"`), open(`"--model", "m", "--no-enable-prefix-caching"`)
	if !strings.Contains(on.Message, "share one prompt cache") || strings.Contains(off.Message, "prompt cache") {
		t.Fatalf("messages: %q and %q", on.Message, off.Message)
	}
	if report.Fingerprint(on) != report.Fingerprint(off) {
		t.Fatalf("the sentence changed the fingerprint")
	}
}

// The cases of the review: what is not read or not there is never a pass, and
// the options that turn the cache off or may do so.
func TestSharedPromptCacheNotShown(t *testing.T) {
	platform := rules.Options{Platform: rules.PlatformKubernetes, PlatformNamespaces: []string{"serving"}}
	sglang := func(args string) string {
		return cacheServer("serving", "lmsysorg/sglang:v1.0.1", `"python", "-m", "sglang.launch_server", "--host", "0.0.0.0"`+args)
	}
	vllm := func(tag, args string) string {
		return cacheServer("serving", "vllm/vllm-openai:"+tag, vllmArgs+args)
	}
	script := func(command string) string {
		return strings.Replace(cacheServer("serving", vllmNew, ""), "args: []", "command: "+command, 1)
	}
	v1 := func(server string) string {
		return strings.Replace(server, "args:", "env: [{name: VLLM_USE_V1, value: \"1\"}]\n        args:", 1)
	}
	for name, c := range map[string]struct {
		server, from string
		findings     int
		note         string
	}{
		"label without Namespace objects": {vllm("v0.36.0", ""), bothTeams, 0, "selects namespaces by label"},
		"start script":                    {script(`["/start.sh"]`), teamA, 0, "may be on"},
		"shell variable":                  {script(`["bash", "-c", "$CMD"]`), teamA, 0, "may be on"},
		"long command":                    {vllm("v0.36.0", `, "`+strings.Repeat("x", 70<<10)+`"`), teamA, 0, "may be on"},
		"decode server":                   {sglang(`, "--disaggregation-mode", "decode"`), bothTeams, 0, ""},
		"decode server with cache": {sglang(`, "--disaggregation-mode", "decode", "--disaggregation-decode-enable-radix-cache"`),
			bothTeams, 1, ""},
		"decode server, short enable": {sglang(`, "--disaggregation-mode", "decode", "--disaggregation-decode-enable-radix"`),
			bothTeams, 1, ""},
		"short decode":       {sglang(`, "--disaggregation-mo", "decode"`), bothTeams, 0, ""},
		"mode from variable": {sglang(`, "--disaggregation-mode", "$(M)"`), bothTeams, 0, "may be on"},
		"two servers": {script(`["bash", "-c", "vllm serve a --api-key k --port 8000 & vllm serve b --api-key k --port 8001"]`),
			bothTeams, 2, ""},
		"mis":                 {sglang(`, "--enable-mis"`), bothTeams, 0, "may be on"},
		"dual chunk":          {sglang(`, "--attention-backend", "dual_chunk_flash_attn"`), bothTeams, 0, "may be on"},
		"short off, vllm":     {vllm("v0.36.0", `, "--no-enable-prefix"`), bothTeams, 0, ""},
		"short off, sglang":   {sglang(`, "--disable-radix"`), bothTeams, 0, ""},
		"old engine option":   {vllm("v0.8.5", `, "--num-scheduler-steps", "8"`), bothTeams, 0, "may be on"},
		"old engine, but set": {vllm("v0.8.5", `, "--num-scheduler-steps", "8", "--enable-prefix-caching"`), bothTeams, 1, ""},
		"embedding task":      {vllm("v0.9.2", `, "--task", "embed"`), bothTeams, 0, "may be on"},
		"0.6.6 with V1":       {v1(vllm("v0.6.6", "")), bothTeams, 1, ""},
		"0.6.6 without V1":    {vllm("v0.6.6", ""), bothTeams, 0, ""},
		"0.6.5 with V1":       {v1(vllm("v0.6.5", "")), bothTeams, 0, "may be on"},
	} {
		t.Run(name, func(t *testing.T) {
			namespaces := cacheTestNamespaces
			if name == "label without Namespace objects" {
				namespaces = ""
			}
			from := c.from
			if from == bothTeams && namespaces != "" {
				from = `[{namespaceSelector: {matchExpressions: [{key: kubernetes.io/metadata.name, operator: In, values: [team-a, team-b]}]}}]`
			}
			out := scanText(t, platform, namespaces, c.server, cachePolicy("serving", from))
			findings, notes := 0, ""
			for _, f := range out.Findings {
				if f.RuleID == "GPW-092" {
					findings++
				}
			}
			for _, s := range out.Skips {
				if s.RuleID == "GPW-092" {
					notes += s.Detail + "\n"
				}
			}
			if findings != c.findings || c.note == "" && notes != "" || !strings.Contains(notes, c.note) {
				t.Errorf("%d findings, want %d; notes %q, want %q", findings, c.findings, notes, c.note)
			}
		})
	}
}

// One finding for a server, with a bounded list, the policies that name its
// callers and a fingerprint that follows the tenants.
func TestSharedPromptCacheOneFinding(t *testing.T) {
	platform := rules.Options{Platform: rules.PlatformKubernetes, PlatformNamespaces: []string{"serving"}}
	// swap, when set, takes the place of the last tenant.
	swap := ""
	find := func(tenants int, policies ...string) rules.Finding {
		t.Helper()
		var names []string
		for i := range tenants {
			names = append(names, fmt.Sprintf("tenant-%02d", i))
		}
		if swap != "" {
			names[tenants-1] = swap
		}
		docs := []string{cacheServer("serving", vllmNew, vllmArgs)}
		for i, p := range policies {
			from := "[{namespaceSelector: {matchExpressions: [{key: kubernetes.io/metadata.name, operator: In, values: [" +
				strings.Join(names[i*tenants/len(policies):(i+1)*tenants/len(policies)], ", ") + "]}]}}]"
			docs = append(docs, strings.Replace(cachePolicy("serving", from), "name: callers", "name: "+p, 1))
		}
		var got []rules.Finding
		for _, f := range scanText(t, platform, docs...).Findings {
			if f.RuleID == "GPW-092" {
				got = append(got, f)
			}
		}
		if len(got) != 1 {
			t.Fatalf("findings: %d", len(got))
		}
		return got[0]
	}
	two, many := find(2, "callers", "z"), find(24, "callers")
	if !strings.Contains(two.Message, "NetworkPolicies callers, z let tenant-00, tenant-01 call it") {
		t.Errorf("message: %s", two.Message)
	}
	if !strings.Contains(many.Message, "tenant-09 and 14 more call it") || strings.Contains(many.Message, "tenant-10") {
		t.Errorf("message: %s", many.Message)
	}
	// A new tenant reopens an accepted finding, also one past the names shown.
	if again := find(24, "callers"); report.Fingerprint(again) != report.Fingerprint(many) {
		t.Error("the fingerprint is not stable")
	}
	for _, other := range []rules.Finding{two, find(25, "callers")} {
		if report.Fingerprint(other) == report.Fingerprint(many) {
			t.Error("more tenants keep the fingerprint")
		}
	}
	// Another tenant in the place of one that is not shown.
	swap = "tenant-99"
	if other := find(24, "callers"); other.Message != many.Message || report.Fingerprint(other) == report.Fingerprint(many) {
		t.Error("another tenant past the names shown keeps the fingerprint")
	}
}

// Without GPW-066 among the rules, an open server is reported here.
func TestSharedPromptCacheWithoutOpenServerRule(t *testing.T) {
	all, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	only := slices.DeleteFunc(all, func(r rules.Rule) bool { return r.ID != "GPW-092" })
	res, err := collect.Decode([]byte(cacheTestNamespaces + cacheServer("team-b", vllmNew, `"--model", "m"`) +
		cachePolicy("team-b", `[{namespaceSelector: {}}, {namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: team-a}}}]`)))
	if err != nil {
		t.Fatal(err)
	}
	out, err := rules.Run(context.Background(), only, res, k8s)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Findings) != 1 {
		t.Fatalf("findings: %v", out.Findings)
	}
}

// With --namespace only that Namespace object is read, so a label may pick
// more than the scan can see.
func TestSharedPromptCacheNarrowedScan(t *testing.T) {
	server := cacheServer("team-a", vllmNew, vllmArgs) + cachePolicy("team-a", bothTeams)
	own := `
apiVersion: v1
kind: Namespace
metadata: {name: team-a, labels: {inference: "yes"}}
`
	for narrowed, want := range map[bool]bool{true: true, false: false} {
		o := rules.Options{Platform: rules.PlatformKubernetes, FromCluster: true}
		if narrowed {
			o.Namespaces = []string{"team-a"}
		}
		notes := ""
		for _, s := range scanText(t, o, own, server).Skips {
			if s.RuleID == "GPW-092" {
				notes += s.Detail
			}
		}
		if strings.Contains(notes, "selects namespaces by label") != want {
			t.Errorf("narrowed %t: notes %q", narrowed, notes)
		}
	}
}

// Two servers in one container are judged apart: each has its own port, cache
// setting and callers.
func TestSharedPromptCacheTwoServers(t *testing.T) {
	platform := rules.Options{Platform: rules.PlatformKubernetes, PlatformNamespaces: []string{"serving"}}
	server := func(first, second string) string {
		return strings.Replace(cacheServer("serving", vllmNew, ""), "args: []",
			`command: ["bash", "-c", "vllm serve a `+first+` & vllm serve b `+second+`"]`, 1)
	}
	// A rule for each port, with the tenants it lets in.
	policy := func(to8000, to8001 string) string {
		rule := func(tenants string, port string) string {
			return "  - from: [{namespaceSelector: {matchExpressions: [{key: kubernetes.io/metadata.name, operator: In, values: [" +
				tenants + "]}]}}]\n    ports: [{port: " + port + "}]\n"
		}
		return "---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: callers, namespace: serving}\n" +
			"spec:\n  podSelector: {matchLabels: {app: llm}}\n  ingress:\n" + rule(to8000, "8000") + rule(to8001, "8001")
	}
	const keyed, one, two = "--api-key k --port 8000", "--api-key k --port 8001", "team-a, team-b"
	for name, c := range map[string]struct {
		server, policy string
		findings       int
		note           string
	}{
		"one tenant each":       {server(keyed, one), policy("team-a", "team-b"), 0, ""},
		"off where two call":    {server(keyed+" --no-enable-prefix-caching", one), policy(two, "team-c"), 0, ""},
		"both shared":           {server(keyed, one), policy(two, two), 2, ""},
		"one of them shared":    {server(keyed, one), policy(two, "team-c"), 1, ""},
		"only the second":       {server(keyed, one), policy("team-c", two), 1, ""},
		"a port not read":       {server(keyed, "--api-key k --port $P"), policy(two, two), 1, "port of one of them is not read"},
		"one port, they differ": {server(keyed, keyed+" --no-enable-prefix-caching"), policy(two, two), 0, "may be on"},
	} {
		out := scanText(t, platform, cacheTestNamespaces, c.server, c.policy)
		prints, notes := map[string]bool{}, ""
		for _, f := range out.Findings {
			if f.RuleID == "GPW-092" {
				prints[report.Fingerprint(f)] = true
				if c.findings > 0 && !strings.Contains(f.Message, "on port 800") {
					t.Errorf("%s: %s", name, f.Message)
				}
			}
		}
		for _, s := range out.Skips {
			if s.RuleID == "GPW-092" {
				notes += s.Detail
			}
		}
		if len(prints) != c.findings || !strings.Contains(notes, c.note) {
			t.Errorf("%s: %d findings, want %d; notes %q", name, len(prints), c.findings, notes)
		}
		// The finding names the port that is shared, and not the other one.
		if name == "only the second" {
			for _, f := range out.Findings {
				if f.RuleID == "GPW-092" && (!strings.Contains(f.Message, "on port 8001 ") || strings.Contains(f.Message, "8000")) {
					t.Errorf("%s: %s", name, f.Message)
				}
			}
		}
	}
	// GPW-066 speaks of the open server only, and of the cache only when that
	// one has it on.
	for cache, want := range map[string]bool{"": true, " --no-enable-prefix-caching": false} {
		out := scanText(t, k8s, cacheTestNamespaces, strings.Replace(server("--port 8000"+cache, one), "namespace: serving", "namespace: team-b", 1),
			strings.Replace(strings.Replace(policy("team-a", "team-a"), "namespace: serving", "namespace: team-b", 1),
				"- from: [", "- from: [{namespaceSelector: {}}, ", 1))
		open, shared := "", 0
		for _, f := range out.Findings {
			switch f.RuleID {
			case "GPW-066":
				open += f.Message
			case "GPW-092":
				shared++
			}
		}
		if open == "" || strings.Contains(open, "prompt cache") != want || shared != 1 {
			t.Errorf("cache %q: GPW-066 %q, %d GPW-092", cache, open, shared)
		}
	}
}

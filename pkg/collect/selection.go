// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"context"
	"fmt"
	"strings"
)

// Selection names the cluster explicitly. Without it the CLI uses whatever
// KUBECONFIG and current-context say, which is easy to get wrong when several
// clusters are configured.
type Selection struct {
	Kubeconfig string // path given with --kubeconfig; empty means the environment
	Context    string // name given with --context; empty means current-context
	// Before, when set, is called with the CLI name before the first cluster
	// call made for that CLI (ResolveCLISel only).
	Before func(cli string)
}

// Args returns the global flags to add to every CLI call.
func (s Selection) Args() []string {
	var a []string
	if s.Kubeconfig != "" {
		a = append(a, "--kubeconfig", s.Kubeconfig)
	}
	if s.Context != "" {
		a = append(a, "--context", s.Context)
	}
	return a
}

// Wrap returns a Runner that adds the selection flags to every call. With no
// selection it returns run unchanged.
func (s Selection) Wrap(run Runner) Runner {
	flags := s.Args()
	if len(flags) == 0 {
		return run
	}
	return func(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
		return run(ctx, name, append(append([]string{}, flags...), args...)...)
	}
}

// ClusterInfo says which cluster a scan is about to talk to.
type ClusterInfo struct {
	CLI        string
	Kubeconfig string // "" means from the environment
	Context    string // the context in effect, "" when it could not be read
	Server     string // API server URL, "" when it could not be read
}

// Describe reads the effective context and API server URL with
// `config view --minify`. That reads the local kubeconfig only and does not
// contact the cluster. Failures leave the fields empty.
func Describe(ctx context.Context, cli string, sel Selection, run Runner) ClusterInfo {
	info := ClusterInfo{CLI: cli, Kubeconfig: sel.Kubeconfig, Context: sel.Context}
	if run == nil {
		run = execRunner
	}
	run = sel.Wrap(run)
	out, _, err := run(ctx, cli, "config", "view", "--minify", "-o",
		`jsonpath={.current-context}{"\n"}{.clusters[0].cluster.server}`)
	if err != nil {
		return info
	}
	lines := strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)
	if lines[0] != "" && sel.Context == "" {
		info.Context = strings.TrimSpace(lines[0])
	}
	if len(lines) == 2 {
		info.Server = strings.TrimSpace(lines[1])
	}
	return info
}

// String is the line printed to stderr before the first cluster call.
func (c ClusterInfo) String() string {
	or := func(v, d string) string {
		if v == "" {
			return d
		}
		return v
	}
	return fmt.Sprintf("cluster: cli=%s kubeconfig=%s context=%s server=%s",
		c.CLI, or(c.Kubeconfig, "from environment"), or(c.Context, "(current context)"), or(c.Server, "(unknown)"))
}

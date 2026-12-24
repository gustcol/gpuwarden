// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// The only namespaces verify ever touches. Everything that takes a namespace
// goes through guard, so a bug elsewhere cannot reach another one.
const (
	TenantA = "tenant-a"
	TenantB = "tenant-b"
	LabNS   = "gpuwarden-e4"
)

var allowedNamespaces = []string{TenantA, TenantB, LabNS}

const (
	// ManagedByLabel and the run label mark every pod verify creates.
	// Cleanup selects on both.
	ManagedByLabel = "app.kubernetes.io/managed-by"
	ManagedByValue = "gpuwarden-verify"
	RunLabel       = "gpuwarden.brainiacs/verify-run"
	ProbeLabel     = "gpuwarden.brainiacs/probe"

	sccBinding = "gpuwarden-e4-scc-privileged"
	gpuKey     = "nvidia.com/gpu"
)

func guard(ns string) error {
	for _, a := range allowedNamespaces {
		if ns == a {
			return nil
		}
	}
	return fmt.Errorf("refusing to act in namespace %q: verify only works in %s", ns, strings.Join(allowedNamespaces, ", "))
}

// Runner runs one command with optional stdin. Tests replace it.
type Runner func(ctx context.Context, stdin []byte, name string, args ...string) (stdout, stderr []byte, err error)

// ExecRunner runs the real binary.
func ExecRunner(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	err := cmd.Run()
	if ctx.Err() != nil {
		err = fmt.Errorf("timed out or cancelled: %w", ctx.Err())
	}
	return so.Bytes(), se.Bytes(), err
}

// Cluster drives the cluster through oc or kubectl. Both take the same
// arguments here, so nothing depends on one of them.
type Cluster struct {
	CLI string
	// Kubeconfig and Context are passed to every call as --kubeconfig and
	// --context when set.
	Kubeconfig string
	Context    string
	Run        Runner
	Poll       time.Duration // pause between status checks
	Sleep      func(time.Duration)
}

// NewCluster returns a Cluster for the given CLI using the real runner.
func NewCluster(cli string) *Cluster {
	return &Cluster{CLI: cli, Run: ExecRunner, Poll: 2 * time.Second, Sleep: time.Sleep}
}

const callTimeout = 90 * time.Second

func (c *Cluster) run(ctx context.Context, stdin []byte, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	full := args
	if c.Kubeconfig != "" {
		full = append([]string{"--kubeconfig", c.Kubeconfig}, full...)
	}
	if c.Context != "" {
		full = append([]string{"--context", c.Context}, full...)
	}
	so, se, err := c.Run(cctx, stdin, c.CLI, full...)
	if err != nil {
		msg := strings.TrimSpace(string(se))
		if msg == "" {
			msg = err.Error()
		}
		return string(so), fmt.Errorf("%s %s: %s", c.CLI, strings.Join(args[:min(len(args), 3)], " "), firstLines(msg, 3))
	}
	return string(so), nil
}

func firstLines(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	if len(l) > n {
		l = l[:n]
	}
	return strings.Join(l, " | ")
}

func tailLines(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, "\n")
}

// IsOpenShift asks the API, not the CLI name: the same binary may talk to
// either platform. Any error counts as plain Kubernetes.
func (c *Cluster) IsOpenShift(ctx context.Context) bool {
	out, err := c.run(ctx, nil, "api-resources", "--api-group=security.openshift.io")
	return err == nil && strings.Contains(out, "securitycontextconstraints")
}

// NamespaceExists checks one of the allowed namespaces.
func (c *Cluster) NamespaceExists(ctx context.Context, ns string) bool {
	if guard(ns) != nil {
		return false
	}
	_, err := c.run(ctx, nil, "get", "namespace", ns)
	return err == nil
}

// PrepareLab makes gpuwarden-e4 usable for broken-mode pods, the way
// lab/b2-shm-probe.sh does: create it if missing, label it for privileged Pod
// Security, and on OpenShift grant the privileged SCC with a rolebinding
// (get first, create only when missing).
func (c *Cluster) PrepareLab(ctx context.Context, openshift bool) error {
	if !c.NamespaceExists(ctx, LabNS) {
		if _, err := c.run(ctx, nil, "create", "namespace", LabNS); err != nil {
			return err
		}
	}
	if _, err := c.run(ctx, nil, "label", "namespace", LabNS, "--overwrite",
		"pod-security.kubernetes.io/enforce=privileged", "pod-security.kubernetes.io/warn=privileged"); err != nil {
		return err
	}
	if !openshift {
		return nil
	}
	if _, err := c.run(ctx, nil, "get", "rolebinding", sccBinding, "-n", LabNS); err == nil {
		return nil
	}
	_, err := c.run(ctx, nil, "create", "rolebinding", sccBinding,
		"--clusterrole=system:openshift:scc:privileged", "--serviceaccount="+LabNS+":default", "-n", LabNS)
	return err
}

// Apply creates a pod from its generated manifest, sent on stdin.
func (c *Cluster) Apply(ctx context.Context, p PodSpec) error {
	if err := guard(p.Namespace); err != nil {
		return err
	}
	data, err := p.JSON()
	if err != nil {
		return err
	}
	_, err = c.run(ctx, data, "apply", "-n", p.Namespace, "-f", "-")
	return err
}

func (c *Cluster) podField(ctx context.Context, ns, pod, path string) (string, error) {
	if err := guard(ns); err != nil {
		return "", err
	}
	out, err := c.run(ctx, nil, "get", "pod", pod, "-n", ns, "-o=jsonpath="+path)
	return strings.TrimSpace(out), err
}

// PodNode returns the node a pod is scheduled on.
func (c *Cluster) PodNode(ctx context.Context, ns, pod string) (string, error) {
	return c.podField(ctx, ns, pod, "{.spec.nodeName}")
}

// PodIP returns the pod IP.
func (c *Cluster) PodIP(ctx context.Context, ns, pod string) (string, error) {
	return c.podField(ctx, ns, pod, "{.status.podIP}")
}

const statusPath = `{.status.phase}/{.status.conditions[?(@.type=="Ready")].status}`

func (c *Cluster) wait(ctx context.Context, ns, pod string, timeout time.Duration, done func(phase, ready string) (bool, error)) error {
	if err := guard(ns); err != nil {
		return err
	}
	poll := c.Poll
	if poll <= 0 {
		poll = time.Second
	}
	sleep := c.Sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	tries := int(timeout/poll) + 1
	last := "unknown"
	for i := 0; i < tries; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		out, err := c.podField(ctx, ns, pod, statusPath)
		if err == nil {
			phase, ready, _ := strings.Cut(out, "/")
			last = phase
			if ok, derr := done(phase, ready); derr != nil || ok {
				return derr
			}
		}
		sleep(poll)
	}
	return fmt.Errorf("pod %s/%s not ready after %s (last phase %q)", ns, pod, timeout, last)
}

// WaitDone waits until the pod has Succeeded. A Failed pod ends the wait
// early.
func (c *Cluster) WaitDone(ctx context.Context, ns, pod string, timeout time.Duration) error {
	return c.wait(ctx, ns, pod, timeout, func(phase, _ string) (bool, error) {
		switch phase {
		case "Succeeded":
			return true, nil
		case "Failed":
			return false, fmt.Errorf("pod %s/%s failed", ns, pod)
		}
		return false, nil
	})
}

// WaitReady waits until the pod is Running and Ready.
func (c *Cluster) WaitReady(ctx context.Context, ns, pod string, timeout time.Duration) error {
	return c.wait(ctx, ns, pod, timeout, func(phase, ready string) (bool, error) {
		switch phase {
		case "Running":
			return ready == "True", nil
		case "Failed", "Succeeded":
			return false, fmt.Errorf("pod %s/%s is %s, expected Running", ns, pod, phase)
		}
		return false, nil
	})
}

// Logs returns the logs of the pod's main container.
func (c *Cluster) Logs(ctx context.Context, ns, pod string) (string, error) {
	if err := guard(ns); err != nil {
		return "", err
	}
	return c.run(ctx, nil, "logs", pod, "-n", ns, "-c", mainContainer)
}

// Exec runs a command in the pod's main container and returns what it printed,
// also when the command failed.
func (c *Cluster) Exec(ctx context.Context, ns, pod string, command ...string) (string, error) {
	if err := guard(ns); err != nil {
		return "", err
	}
	return c.run(ctx, nil, append([]string{"exec", pod, "-n", ns, "-c", mainContainer, "--"}, command...)...)
}

// Describe returns the tail of `describe pod`, where the events are.
func (c *Cluster) Describe(ctx context.Context, ns, pod string) string {
	if guard(ns) != nil {
		return ""
	}
	out, _ := c.run(ctx, nil, "describe", "pod", pod, "-n", ns)
	return tailLines(out, 15)
}

// DeleteRun deletes the pods of one run in one namespace. The selector
// names the managed-by label and the run id, so only pods this run created
// can match.
func (c *Cluster) DeleteRun(ctx context.Context, ns, runID string) error {
	if err := guard(ns); err != nil {
		return err
	}
	if runID == "" {
		return fmt.Errorf("refusing to delete pods without a run id")
	}
	sel := fmt.Sprintf("%s=%s,%s=%s", ManagedByLabel, ManagedByValue, RunLabel, runID)
	_, err := c.run(ctx, nil, "delete", "pod", "-n", ns, "-l", sel, "--ignore-not-found", "--wait=false")
	return err
}

// Taint is a node taint, as read from the node object.
type Taint struct{ Key, Value, Effect string }

// NodeInfo is the part of a node object verify needs.
type NodeInfo struct {
	Name        string
	Allocatable map[string]string
	Taints      []Taint
}

// Nodes lists the nodes with their allocatable resources and taints.
func (c *Cluster) Nodes(ctx context.Context) ([]NodeInfo, error) {
	out, err := c.run(ctx, nil, "get", "nodes", "-o", "json")
	if err != nil {
		return nil, err
	}
	var list struct {
		Items []struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Spec struct {
				Taints []struct {
					Key    string `json:"key"`
					Value  string `json:"value"`
					Effect string `json:"effect"`
				} `json:"taints"`
			} `json:"spec"`
			Status struct {
				Allocatable map[string]string `json:"allocatable"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		return nil, fmt.Errorf("cannot parse node list: %w", err)
	}
	var res []NodeInfo
	for _, n := range list.Items {
		ni := NodeInfo{Name: n.Metadata.Name, Allocatable: n.Status.Allocatable}
		for _, t := range n.Spec.Taints {
			ni.Taints = append(ni.Taints, Taint{t.Key, t.Value, t.Effect})
		}
		res = append(res, ni)
	}
	return res, nil
}

// GPUNodes returns the allocatable count of a GPU resource (for example
// nvidia.com/gpu) per node, for nodes that have at least one.
func (c *Cluster) GPUNodes(ctx context.Context, resource string) (map[string]int, error) {
	if resource == "" {
		resource = gpuKey
	}
	nodes, err := c.Nodes(ctx)
	if err != nil {
		return nil, err
	}
	res := map[string]int{}
	for _, n := range nodes {
		if v, ok := model.QuantityInt(n.Allocatable[resource]); ok && v > 0 {
			res[n.Name] = v
		}
	}
	return res, nil
}

// RuntimeClassExists reports whether the (cluster scoped) RuntimeClass exists.
func (c *Cluster) RuntimeClassExists(ctx context.Context, name string) bool {
	_, err := c.run(ctx, nil, "get", "runtimeclass", name)
	return err == nil
}

func sortedKeys(m map[string]int) []string {
	k := make([]string, 0, len(m))
	for n := range m {
		k = append(k, n)
	}
	sort.Strings(k)
	return k
}

// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Host mode limits for B1. The probe runs on a GPU that may serve other
// processes, so it never asks for "all free memory".
const (
	DefaultCapMiB  = 4096
	MaxCapMiB      = 8192
	hostReserveMiB = 8192 // free memory that must remain beyond the cap
)

var deviceRE = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// DockerOptions configure the host mode of B1: two containers run with the
// docker CLI, no cluster involved.
type DockerOptions struct {
	Run    Runner // runs docker and nvidia-smi
	Image  string
	Device string // GPU index or UUID, default "0"
	CapMiB int
	// AppArmorUnconfined runs the probe containers without the host's
	// docker-default AppArmor profile. Some hosts ship a profile that blocks
	// the unix seqpacket socket recent NVIDIA drivers open when a CUDA
	// context is created, so every CUDA program fails with "OS call failed or
	// operation not supported". Opt-in only; capabilities stay dropped.
	AppArmorUnconfined bool
	RunID              string
	Keep               bool
	Timeout            time.Duration // per container, includes the build
	Log                io.Writer
	Token              func() string
	Now                func() time.Time
}

// ValidateCap checks the --cap-mib value.
func ValidateCap(c int) error {
	if c < 64 || c > MaxCapMiB {
		return fmt.Errorf("--cap-mib must be between 64 and %d, got %d", MaxCapMiB, c)
	}
	return nil
}

type gpuInfo struct {
	Name, Driver    string
	FreeMiB, TotMiB int
}

func parseSMI(out string) (gpuInfo, error) {
	line := strings.TrimSpace(strings.SplitN(strings.TrimSpace(out), "\n", 2)[0])
	f := strings.Split(line, ",")
	if len(f) != 4 {
		return gpuInfo{}, fmt.Errorf("unexpected nvidia-smi output %q", line)
	}
	free, err1 := strconv.Atoi(strings.TrimSpace(f[2]))
	tot, err2 := strconv.Atoi(strings.TrimSpace(f[3]))
	if err1 != nil || err2 != nil {
		return gpuInfo{}, fmt.Errorf("cannot read memory figures from %q", line)
	}
	return gpuInfo{Name: strings.TrimSpace(f[0]), Driver: strings.TrimSpace(f[1]), FreeMiB: free, TotMiB: tot}, nil
}

func (o DockerOptions) logf(format string, a ...any) {
	if o.Log != nil {
		fmt.Fprintf(o.Log, format+"\n", a...)
	}
}

// dockerRunArgs builds the docker run command for one container. It never
// passes --privileged and drops every capability.
func dockerRunArgs(name, device, image, script string, unconfined bool) []string {
	args := []string{
		"run", "--name", name, "--gpus", "device=" + device,
		"--user", "1001:1001", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
	}
	if unconfined {
		args = append(args, "--security-opt", "apparmor=unconfined")
	}
	return append(args,
		"--memory", "1g", "--pids-limit", "256",
		"--tmpfs", "/work:rw,exec,size=256m,mode=1777",
		"-e", "HOME=/work", "-e", "TMPDIR=/work", "--workdir", "/work",
		image, "/bin/sh", "-c", script,
	)
}

// RunB1Docker runs B1 against the local GPU through docker. The positive
// control is a single container that writes, frees and reads in one process;
// the isolated case is a writer container followed by a separate reader
// container. Containers are named gpuwarden-b1-<run>-* and only those are
// removed.
func RunB1Docker(ctx context.Context, o DockerOptions) ProbeResult {
	res := ProbeResult{ID: "B1", Name: "gpu memory"}
	fail := func(format string, a ...any) ProbeResult {
		res.Verdict, res.Reason = Inconclusive, fmt.Sprintf(format, a...)
		return res
	}
	if o.Device == "" {
		o.Device = "0"
	}
	if !deviceRE.MatchString(o.Device) {
		return fail("invalid GPU device %q", o.Device)
	}
	if err := ValidateCap(o.CapMiB); err != nil {
		return fail("%v", err)
	}
	if err := CheckImage(o.Image); err != nil {
		return fail("%v", err)
	}
	if o.RunID == "" {
		o.RunID = RandomHex(3)
	}
	if o.Token == nil {
		o.Token = func() string { return RandomHex(8) }
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Timeout == 0 {
		o.Timeout = 15 * time.Minute
	}

	out, se, err := o.Run(ctx, nil, "nvidia-smi", "-i", o.Device,
		"--query-gpu=name,driver_version,memory.free,memory.total", "--format=csv,noheader,nounits")
	if err != nil {
		return fail("nvidia-smi failed (%v %s): B1 needs a GPU on this host", err, firstLines(string(se), 2))
	}
	info, err := parseSMI(string(out))
	if err != nil {
		return fail("%v", err)
	}
	o.logf("B1 host mode: gpu=%q driver=%s free=%d MiB of %d MiB, cap=%d MiB", info.Name, info.Driver, info.FreeMiB, info.TotMiB, o.CapMiB)
	if info.FreeMiB < o.CapMiB+hostReserveMiB {
		return fail("refusing to run: %d MiB free on the GPU, need at least cap + %d MiB = %d MiB so other processes keep their memory",
			info.FreeMiB, hostReserveMiB, o.CapMiB+hostReserveMiB)
	}

	var created []string
	defer func() {
		if o.Keep {
			o.logf("keeping containers %s (remove with: docker rm -f <name>)", strings.Join(created, ", "))
			return
		}
		for _, n := range created {
			if !strings.HasPrefix(n, "gpuwarden-b1-"+o.RunID+"-") {
				continue // never remove anything this run did not name
			}
			cctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			_, _, _ = o.Run(cctx, nil, "docker", "rm", "-f", n)
			cancel()
		}
	}()
	prefix := fmt.Sprintf("GPU %q driver %s cap %d MiB", info.Name, info.Driver, o.CapMiB)
	runOne := func(role, mode, marker string) (string, time.Duration, error) {
		name := fmt.Sprintf("gpuwarden-b1-%s-%s", o.RunID, role)
		created = append(created, name)
		cctx, cancel := context.WithTimeout(ctx, o.Timeout)
		defer cancel()
		start := o.Now()
		so, se, err := o.Run(cctx, nil, "docker", dockerRunArgs(name, o.Device, o.Image, b1RunScript(mode, marker, o.CapMiB), o.AppArmorUnconfined)...)
		el := o.Now().Sub(start)
		o.logf("  container %s finished in %s", name, el.Round(time.Millisecond))
		if err != nil {
			return "", el, fmt.Errorf("container %s failed: %v: %s", name, err, tailLines(string(se)+string(so), 8))
		}
		return string(so), el, nil
	}
	mode := func(r ModeResult, t time.Duration) *ModeResult {
		r.Detail = fmt.Sprintf("%s, %s: %s", prefix, t.Round(time.Millisecond), r.Detail)
		r.Namespaces, r.Node = []string{}, "host"
		return &r
	}

	marker := "gpuwarden-b1-" + o.Token()
	sout, t1, err := runOne("selftest", "selftest", marker)
	if err != nil {
		res.Broken = mode(errResult(err), t1)
	} else {
		res.Broken = mode(evalSelftest(sout), t1)
	}

	marker = "gpuwarden-b1-" + o.Token()
	wout, t2, err := runOne("writer", "write", marker)
	var iso ModeResult
	var t3 time.Duration
	if err != nil {
		iso = errResult(err)
	} else {
		var rout string
		rout, t3, err = runOne("reader", "read", marker)
		if err != nil {
			iso = errResult(err)
		} else {
			iso = evalPair(wout, rout)
		}
	}
	res.Isolated = mode(iso, t2+t3)
	res.Verdict, res.Reason = Decide(res.Broken, res.Isolated)
	return res
}

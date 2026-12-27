// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strings"
	"time"
)

// maxBootID is the longest boot id kept. The kernel writes a 36 byte UUID.
const maxBootID = 64

// runID names one run of the agent.
func runID(now time.Time) string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("t%x", now.UnixNano())
	}
	return hex.EncodeToString(b)
}

// bootID is the boot id of the node's kernel, "" when it cannot be read. A
// container sees the value of the node.
func bootID(procRoot string) string {
	data, err := readSmall(filepath.Join(procRoot, "sys", "kernel", "random", "boot_id"))
	if err != nil {
		return ""
	}
	id := strings.TrimSpace(string(data))
	if len(id) > maxBootID {
		return ""
	}
	return id
}

// configHash covers the settings that change what the agent sees. The
// version is part of it. The node name, the output, the listen address and
// the path of a pods file are not.
//
// Of the DCGM address only the scheme, the kind of host (loopback, IP address,
// the node's own name or another name), the port and whether a path is set go
// in. The hash is not salted, so a value in it could be found by guessing: the
// host name, the path, the user, the password and the query stay out. The
// address also differs from node to node, since the DaemonSet uses the node's
// own.
func configHash(cfg Config) string {
	dcgm := "off"
	if cfg.DCGMURL != "" {
		dcgm = "unreadable"
		if u, err := url.Parse(cfg.DCGMURL); err == nil {
			host := strings.ToLower(u.Hostname())
			ip := net.ParseIP(host)
			node := strings.ToLower(cfg.Node)
			switch {
			case host == "localhost" || ip != nil && ip.IsLoopback():
				host = "loopback"
			case ip != nil:
				host = "ip"
			case node != "" && (host == node || strings.HasPrefix(host, node+".")):
				host = "node"
			case host != "":
				host = "name"
			}
			path := u.Path != "" && u.Path != "/"
			dcgm = fmt.Sprintf("%s %s %s path=%t", u.Scheme, host, u.Port(), path)
		}
	}
	proc := "off"
	if cfg.HostPID {
		proc = cfg.ProcRoot
	}
	pods := "off"
	switch cfg.Pods.(type) {
	case nil:
	case *KubePods:
		pods = "api"
	case FilePods:
		pods = "file"
	default:
		pods = "other"
	}
	in := fmt.Appendf(nil, "version=%q\ninterval=%s\ndcgm=%q\nproc=%q\npods=%s\n",
		cfg.Version, cfg.Interval, dcgm, proc, pods)
	// Added only when set, so that the hash of other agents stays as it was.
	if cfg.SlurmNode {
		in = append(in, "slurm-node=true\n"...)
	}
	sum := sha256.Sum256(in)
	return hex.EncodeToString(sum[:8])
}

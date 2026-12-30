// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package nodecheck

import (
	"bufio"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	vfioGroupRe = regexp.MustCompile(`^(noiommu-)?[0-9]+$`)
	vfioCdevRe  = regexp.MustCompile(`^vfio[0-9]+$`)
)

// kvmVFIODevice looks at who can open the files that give a process a device:
// the group files and the files of single devices. /dev/vfio/vfio is open to
// all by design and is not looked at.
// https://docs.kernel.org/driver-api/vfio.html
//
// It does not ask whether virtual machines run: the files are only there when
// a device is bound to VFIO, and an open one is a risk on any node.
func (h *host) kvmVFIODevice() Result {
	p, err := h.devices(vfioGroupRe, "dev/vfio")
	if err == nil {
		var more []string
		more, err = h.devices(vfioCdevRe, "dev/vfio/devices")
		p = append(p, more...)
	}
	if err != nil {
		return unknown("/dev/vfio could not be read")
	}
	return h.openToAll(p, Critical, "any user can take over the device behind it")
}

// libvirtConf are the configuration files of the daemons that answer on the
// sockets and ports looked at.
var libvirtConf = []string{"etc/libvirt/libvirtd.conf", "etc/libvirt/virtproxyd.conf"}

var libvirtSockets = []struct {
	path  string
	confs []string // nil asks proxyConfs
}{
	{"run/libvirt/libvirt-sock", nil},
	{"run/libvirt/virtqemud-sock", []string{"etc/libvirt/virtqemud.conf"}},
}

// proxyConfs are the configuration files of the daemon that answers on
// libvirt-sock and on the TCP port. Where virtqemud has its own socket, the
// daemons are the modular ones and virtproxyd answers, so what a
// libvirtd.conf left from before says does not count.
// https://libvirt.org/daemons.html
func (h *host) proxyConfs() []string {
	if _, err := h.stat("run/libvirt/virtqemud-sock"); err == nil {
		return []string{"etc/libvirt/virtproxyd.conf"}
	}
	return libvirtConf
}

// confValue returns a setting of a libvirt configuration file, or "" when it
// is not set. The first line that sets it counts, as in virConfGetValue.
func (h *host) confValue(rel, key string) (string, error) {
	data, _, err := h.read(rel)
	if missing(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	lines := bufio.NewScanner(strings.NewReader(string(data)))
	for lines.Scan() {
		name, value, ok := strings.Cut(strings.TrimSpace(lines.Text()), "=")
		if !ok || strings.TrimSpace(name) != key {
			continue
		}
		value = strings.TrimSpace(value)
		if rest, ok := strings.CutPrefix(value, `"""`); ok {
			value, _, _ = strings.Cut(rest, `"""`)
		} else if len(value) > 1 && (value[0] == '"' || value[0] == '\'') {
			value, _, _ = strings.Cut(value[1:], value[:1])
		} else {
			value, _, _ = strings.Cut(value, "#")
		}
		return strings.TrimSpace(value), nil
	}
	return "", lines.Err()
}

// anySet returns the first file in which a setting is "none".
func (h *host) anySet(confs []string, key string) (none string, err error) {
	for _, c := range confs {
		v, e := h.confValue(c, key)
		switch {
		case e != nil:
			err = e
		case v == "none":
			return c, nil
		}
	}
	return "", err
}

// kvmLibvirtSocket looks for two ways to reach libvirt without proving who one
// is. A connection to its read-write socket is as good as root:
// https://libvirt.org/daemons.html and https://libvirt.org/auth.html
//
// A socket open to every user is how libvirt is shipped where polkit decides,
// so it counts only when a configuration turns authentication off.
func (h *host) kvmLibvirtSocket() Result {
	var open []string
	var bad, unread []string
	for _, s := range libvirtSockets {
		info, err := h.stat(s.path)
		switch {
		case missing(err):
			continue
		case err != nil:
			unread = append(unread, "/"+s.path)
			continue
		case info.IsDir() || info.Mode().Perm()&0o002 == 0:
			continue
		}
		open = append(open, "/"+s.path)
		confs := s.confs
		if confs == nil {
			confs = h.proxyConfs()
		}
		conf, err := h.anySet(confs, "auth_unix_rw")
		switch {
		case err != nil:
			unread = append(unread, "the settings of /"+s.path)
		case conf != "":
			bad = append(bad, "/"+s.path+` is open to every user and /`+conf+` sets auth_unix_rw = "none", so any user has root through libvirt`)
		}
	}
	tcp := h.libvirtTCP()
	bad = append(bad, tcp.bad...)
	unread = append(unread, tcp.unread...)
	_, confErr := h.stat("etc/libvirt")
	_, runErr := h.stat("run/libvirt")
	switch {
	case len(bad) > 0:
		state := Warning
		if tcp.critical || len(bad) > len(tcp.bad) {
			state = Critical
		}
		return Result{State: state, Message: strings.Join(bad, "; ")}
	case len(unread) > 0:
		return unknown("could not be read: " + strings.Join(unread, ", "))
	case missing(confErr) && missing(runErr):
		return Result{State: NotApplicable}
	}
	message := "no libvirt socket or TCP port that asks for nothing was found; polkit rules, group members and TLS were not checked"
	if len(open) > 0 {
		message = strings.Join(open, " and ") + " is open to every user and authentication is not turned off, so polkit decides where libvirt was built with it; its rules, group members and TLS were not checked"
	}
	return Result{State: OK, Message: message}
}

type tcpFinding struct {
	bad, unread []string
	critical    bool
}

// libvirtPort is the registered port of libvirt without TLS.
const libvirtPort = 16509

// libvirtTCP judges a listener on the libvirt port without TLS. Its default
// authentication is SASL, and only the GSSAPI mechanism encrypts well enough:
// https://libvirt.org/auth.html
func (h *host) libvirtTCP() (t tcpFinding) {
	// Without libvirt's configuration the port is not taken to be libvirt's.
	if _, err := h.stat("etc/libvirt"); missing(err) {
		return t
	} else if err != nil {
		t.unread = []string{"/etc/libvirt"}
		return t
	}
	listening := false
	for _, f := range []string{"proc/1/net/tcp", "proc/1/net/tcp6"} {
		found, err := h.listensOutside(f, libvirtPort)
		listening = listening || found
		if err != nil && !(f == "proc/1/net/tcp6" && missing(err)) {
			t.unread = []string{"/" + f}
		}
	}
	if !listening {
		return t
	}
	t.unread = nil
	const at = "TCP port 16509, which has no TLS, listens beyond the node"
	conf, err := h.anySet(h.proxyConfs(), "auth_tcp")
	switch {
	case err != nil:
		t.unread = []string{"the libvirt settings for " + at}
	case conf != "":
		t.bad, t.critical = []string{at + ` and /` + conf + ` sets auth_tcp = "none", so anyone who reaches it has root through libvirt`}, true
	default:
		data, _, err := h.read("etc/sasl2/libvirt.conf")
		if err != nil || !onlyGSSAPI(string(data)) {
			t.bad = []string{at + "; libvirt asks for SASL there, but /etc/sasl2/libvirt.conf does not limit it to GSSAPI, the only mechanism libvirt recommends for encryption"}
		}
	}
	return t
}

func onlyGSSAPI(conf string) bool {
	found := false
	for _, line := range strings.Split(conf, "\n") {
		name, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if ok && strings.TrimSpace(name) == "mech_list" {
			found = strings.EqualFold(strings.TrimSpace(value), "gssapi")
		}
	}
	return found
}

// listensOutside says whether a program of root listens on a port at an
// address other than loopback. Any user may listen on 16509, which does not
// make that program libvirt.
func (h *host) listensOutside(rel string, port uint64) (bool, error) {
	full, err := h.resolve(rel)
	if err != nil {
		return false, err
	}
	f, _, err := openRegular(full)
	if err != nil {
		return false, err
	}
	defer f.Close()
	lines := bufio.NewScanner(f)
	for n := 0; lines.Scan(); n++ {
		if n%1024 == 1023 && time.Now().After(h.stopBy) {
			return false, errors.New("time ran out")
		}
		fields := strings.Fields(lines.Text())
		// The eighth field is the user who owns the socket.
		if len(fields) < 8 || fields[3] != "0A" || fields[7] != "0" {
			continue
		}
		addr, p, ok := strings.Cut(fields[1], ":")
		if n, err := strconv.ParseUint(p, 16, 16); ok && err == nil && n == port && !loopback(addr) {
			return true, nil
		}
	}
	return false, lines.Err()
}

// loopback says whether a hex address of /proc/net/tcp on a little endian
// machine is in 127.0.0.0/8 or is ::1.
func loopback(hex string) bool {
	switch len(hex) {
	case 8:
		return strings.HasSuffix(hex, "7F")
	case 32:
		return hex == "00000000000000000000000001000000" ||
			strings.HasPrefix(hex, "0000000000000000FFFF0000") && strings.HasSuffix(hex, "7F")
	}
	return false
}

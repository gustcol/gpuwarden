// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package records

import (
	"bytes"
	"regexp"
)

var (
	psLine     = regexp.MustCompile(`^ *[0-9]+ +[0-9]+ +[0-9]+ +[A-Z][a-z]{2} [A-Z][a-z]{2} +[0-9]{1,2} [0-9:]{8} [0-9]{4} `)
	auditStart = regexp.MustCompile(`^(?:node=[^ ]+ )?type=[A-Z0-9_]+ msg=audit\([0-9]+\.[0-9]+:[0-9]+\):`)
)

// ExpectedLine says whether a line shows that a file is what a source of this
// type reads: a header or a line in its format, whether or not it gives a
// record. A file without one, such as the message of a command that was not
// found, says nothing about what happened. known is false for a type that has
// no such test here.
func ExpectedLine(source string, line []byte) (is, known bool) {
	object := bytes.HasPrefix(bytes.TrimSpace(line), []byte("{"))
	switch source {
	case "sacct":
		return bytes.Contains(line, []byte("JobID")) && bytes.Contains(line, []byte("|")), true
	case "kube", "netobserv":
		return object, true
	case "sshd-journal":
		return object && bytes.Contains(line, []byte("__REALTIME_TIMESTAMP")), true
	case "sshd-log":
		return programHeader.Match(line), true
	case "ps":
		return psLine.Match(line), true
	case "auditd":
		return auditStart.Match(line), true
	}
	return false, false
}

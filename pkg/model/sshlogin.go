// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

// KindSlurmSSH is how the sshd of a compute node lets users in, from its saved
// files.
const KindSlurmSSH = "SlurmSSHLogin"

// SSHLogin is what sshd and PAM do with a login.
type SSHLogin struct {
	// UsePAM is "yes", "no", or "" when sshd_config could not be judged.
	UsePAM string
	// AuthMethods is the value of AuthenticationMethods for every user.
	// MatchAuthMethods holds those of Match blocks, which apply to some.
	AuthMethods, MatchAuthMethods []string
	// Account and Session are the PAM stacks of sshd, nil when not judged.
	Account, Session []PAMLine
	// Access holds the lines that pam_access reads of access.conf and then of
	// each file of access.d, one list for a file. It is nil without
	// access.conf or when a file could not be read.
	Access [][]string
	// Admins are the users and groups that the operator named as admins.
	Admins []string
	// SSHDNotes says what was taken on trust in sshd_config.
	SSHDNotes []string
	// SSHDProblems, AccountProblems and SessionProblems say why a part could
	// not be judged.
	SSHDProblems, AccountProblems, SessionProblems []string
}

// PAMLine is one line of a PAM stack. Included files are put in its place; a
// substack keeps its own lines in Sub.
type PAMLine struct {
	// Actions maps a return value, "default" included, to ignore, bad, die,
	// ok, done, reset or a number of lines to jump over.
	Actions map[string]string
	Module  string // base name, such as pam_unix.so
	Args    []string
	Sub     []PAMLine
}

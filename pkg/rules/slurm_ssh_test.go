// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

const (
	sshdOK    = "UsePAM yes\n"
	adoptDeny = "account required pam_slurm_adopt.so action_adopt_failure=deny action_generic_failure=deny\n"
	baseStack = "account required pam_nologin.so\naccount required pam_unix.so\n"
	sessions  = "session required pam_loginuid.so\nsession required pam_unix.so\n"
)

// sshScan judges a folder with the given files and returns the ids of the ssh
// findings and whether one of the rules could not judge.
func sshScan(t *testing.T, files map[string]string) (ids []string, incomplete bool) {
	t.Helper()
	dir := t.TempDir()
	for name, data := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := collect.SlurmFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	all, err := rules.DefaultSlurm()
	if err != nil {
		t.Fatal(err)
	}
	var rs []rules.Rule
	for _, r := range all {
		if strings.HasPrefix(r.Check, "slurm-ssh-") {
			rs = append(rs, r)
		}
	}
	for _, f := range rules.EvaluateFor(rs, res.Resources, rules.PlatformSlurm) {
		if !slices.Contains(ids, f.RuleID) {
			ids = append(ids, f.RuleID)
		}
	}
	slices.Sort(ids)
	for _, s := range rules.SSHNotes(rs, res.Resources, rules.Options{Platform: rules.PlatformSlurm}) {
		if s.Reason == rules.SkipSetting {
			incomplete = true
		}
	}
	return ids, incomplete
}

func TestSlurmSSHLogin(t *testing.T) {
	// The stack of a RHEL node: password-auth as authselect writes it.
	rhel := func(localuser string) map[string]string {
		return map[string]string{
			"sshd_config": sshdOK,
			"pam.d/sshd":  "account required pam_sepermit.so\naccount required pam_nologin.so\naccount include password-auth\n-account required pam_slurm_adopt.so action_adopt_failure=deny action_generic_failure=deny\nsession include password-auth\n",
			"pam.d/password-auth": "account required pam_unix.so\n" + localuser +
				"account sufficient pam_usertype.so issystem\naccount [default=bad success=ok user_unknown=ignore] pam_sss.so\naccount required pam_permit.so\nsession required pam_unix.so\n",
		}
	}
	stack := func(account, session string, more ...string) map[string]string {
		m := map[string]string{"sshd_config": sshdOK, "pam.d/sshd": account + session}
		for i := 0; i+1 < len(more); i += 2 {
			m[more[i]] = more[i+1]
		}
		return m
	}
	access := func(order, conf string) map[string]string {
		return stack(baseStack+order, sessions, "access.conf", conf)
	}
	adoptFirst := strings.Replace(adoptDeny, "required", "sufficient", 1) + "account required pam_access.so\n"
	accessFirst := "account sufficient pam_access.so\n" + adoptDeny
	without := func(m map[string]string, name string) map[string]string { delete(m, name); return m }

	cases := map[string]struct {
		files      map[string]string
		want       string
		incomplete bool
	}{
		"good":                                  {stack(baseStack+adoptDeny, sessions), "", false},
		"good, as on a RHEL node":               {rhel(""), "", false},
		"localuser, looks right":                {rhel("account sufficient pam_localuser.so\n"), "GPW-120", false},
		"no adopt":                              {stack(baseStack, sessions), "GPW-120", false},
		"UsePAM missing":                        {stack(baseStack+adoptDeny, sessions, "sshd_config", "PermitRootLogin no\n"), "GPW-120", false},
		"UsePAM first value wins":               {stack(baseStack+adoptDeny, sessions, "sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nUsePAM yes\n", "sshd_config.d/10-x.conf", "UsePAM no\n"), "GPW-120", false},
		"optional":                              {stack(baseStack+strings.Replace(adoptDeny, "required", "optional", 1), sessions), "GPW-120", false},
		"sufficient alone":                      {stack(baseStack+strings.Replace(adoptDeny, "required", "sufficient", 1), sessions), "GPW-120", false},
		"no jobs ignored":                       {stack(baseStack+strings.TrimSpace(adoptDeny)+" action_no_jobs=ignore\n", sessions), "GPW-120", false},
		"other service":                         {stack(baseStack+strings.TrimSpace(adoptDeny)+" service=login\n", sessions), "GPW-120", false},
		"permit sufficient":                     {stack("account sufficient pam_permit.so\n"+adoptDeny, sessions), "GPW-120", false},
		"system accounts only":                  {stack("account sufficient pam_succeed_if.so uid < 1000 quiet\n"+baseStack+adoptDeny, sessions), "", false},
		"admins after adopt":                    {access(adoptFirst, "+:(wheel):ALL\n-:ALL:ALL\n"), "", false},
		"admins before adopt":                   {access(accessFirst, "+:(wheel):ALL\n-:ALL:ALL\n"), "", false},
		"access.conf without a deny":            {access(accessFirst, "+:(wheel):ALL\n"), "GPW-120", false},
		"access.conf lets a net in":             {access(accessFirst, "+:ALL:192.0.2.0/24\n-:ALL:ALL\n"), "", true},
		"access.conf missing":                   {without(access(accessFirst, ""), "access.conf"), "", true},
		"admin list file":                       {stack(baseStack+"account sufficient pam_listfile.so item=user sense=allow onerr=fail file=/etc/admins\n"+adoptDeny, "session [default=1 success=ignore] pam_listfile.so item=group sense=allow onerr=fail file=/etc/admingroups\n-session optional pam_systemd.so\n"+sessions), "", false},
		"pam_systemd":                           {stack(baseStack+adoptDeny, sessions+"-session optional pam_systemd.so\n"), "GPW-121", false},
		"pam_systemd included":                  {stack(baseStack+adoptDeny, "@include common-session\n", "pam.d/common-session", "session optional pam_systemd.so\n"), "GPW-121", false},
		"keyboard-interactive":                  {stack(baseStack+adoptDeny, sessions, "sshd_config", sshdOK+"AuthenticationMethods publickey,keyboard-interactive\n"), "GPW-121", false},
		"keyboard-interactive for some":         {stack(baseStack+adoptDeny, sessions, "sshd_config", sshdOK+"Match Group x\nAuthenticationMethods keyboard-interactive\n"), "", true},
		"keyboard-interactive after Match all":  {stack(baseStack+adoptDeny, sessions, "sshd_config", sshdOK+"Match Group x\nMatch all\nAuthenticationMethods keyboard-interactive\n"), "GPW-121", false},
		"a second value is not used":            {stack(baseStack+adoptDeny, sessions, "sshd_config", sshdOK+"AuthenticationMethods publickey\nAuthenticationMethods keyboard-interactive\n"), "", false},
		"Match with other settings":             {stack(baseStack+adoptDeny, sessions, "sshd_config", sshdOK+"Match User x\nPasswordAuthentication yes\nAuthenticationMethods publickey\n"), "", false},
		"a jump counts included lines":          {stack("account [success=1 default=ignore] pam_unix.so\naccount include node\naccount required pam_permit.so\n", sessions, "pam.d/node", "account requisite pam_deny.so\n"+adoptDeny), "", false},
		"a jump counts a substack once":         {stack("account [success=1 default=ignore] pam_unix.so\naccount substack node\naccount required pam_permit.so\n", sessions, "pam.d/node", "account requisite pam_deny.so\n"+adoptDeny), "GPW-120", false},
		"action_unknown allow":                  {stack(baseStack+strings.TrimSpace(adoptDeny)+" action_unknown=allow\n", sessions), "GPW-121", false},
		"old pam_slurm":                         {stack(baseStack+"account required pam_slurm.so\n", sessions), "GPW-121", false},
		"defaults fail open":                    {stack(baseStack+"account required pam_slurm_adopt.so\n", sessions), "GPW-122", false},
		"generic only":                          {stack(baseStack+"account required pam_slurm_adopt.so action_adopt_failure=deny\n", sessions), "GPW-122", false},
		"unknown module decides":                {stack("account sufficient pam_magic.so\n"+adoptDeny, sessions), "", true},
		"unknown module cannot help":            {stack("account required pam_magic.so\n"+adoptDeny, sessions), "", false},
		"only adopt in a substack":              {stack("account substack node\n"+baseStack, sessions, "pam.d/node", adoptDeny), "", false},
		"done in a substack":                    {stack("account substack node\n"+adoptDeny, sessions, "pam.d/node", "account sufficient pam_permit.so\n"), "", false},
		"done in an include":                    {stack("account include node\n"+adoptDeny, sessions, "pam.d/node", "account sufficient pam_permit.so\n"), "GPW-120", false},
		"included file missing":                 {stack("account include gone\n"+adoptDeny, sessions), "", true},
		"no pam.d/sshd":                         {map[string]string{"sshd_config": sshdOK}, "", true},
		"no sshd_config":                        {map[string]string{"pam.d/sshd": baseStack + adoptDeny + sessions}, "", true},
		"bad control":                           {stack("account [success=maybe] pam_unix.so\n"+adoptDeny, sessions), "", true},
		"UsePAM no, pam.d not needed":           {map[string]string{"sshd_config": "UsePAM no\n"}, "GPW-120", false},
		"last access line without a line break": {access(accessFirst, "+:(wheel):ALL\n-:ALL:ALL"), "GPW-120", false},
		"leading space in access.conf":          {access(accessFirst, "+:(wheel):ALL\n -:ALL:ALL\n"), "GPW-120", false},
		"keywords ignore case":                  {access(accessFirst, "+:all:ALL\n-:ALL:ALL\n"), "GPW-120", false},
		"ALL later in the list":                 {access(accessFirst, "+:root ALL:ALL\n-:ALL:ALL\n"), "GPW-120", false},
		"lower case deny":                       {access(accessFirst, "-:all:all\n"), "", false},
		"deny all except local":                 {access(accessFirst, "-:ALL:ALL EXCEPT LOCAL\n"), "", false},
		"cron line before the deny":             {access(accessFirst, "+:ALL:cron crond\n-:ALL:ALL\n"), "", false},
		"trailing backslash":                    {access(accessFirst, "+:(wheel):ALL \\\n-:ALL:ALL\n"), "", false},
		"netgroup":                              {access(accessFirst, "+:@adm:ALL\n-:ALL:ALL\n"), "", true},
		"other separator":                       {stack(baseStack+"account sufficient pam_access.so listsep=;\n"+adoptDeny, sessions, "access.conf", "-:ALL:ALL\n"), "", true},
		"access.d is read after":                {stack(baseStack+"account sufficient pam_access.so\n"+adoptDeny, sessions, "access.conf", "+:(wheel):ALL\n", "access.d/10.conf", "-:ALL:ALL\n"), "", false},
		"access list names the tenants":         {stack(baseStack+"account required pam_access.so\n", sessions, "access.conf", "+:(tenant):ALL\n-:ALL:ALL\n"), "GPW-120", false},
		"two uid tests":                         {stack("account [success=ignore default=1] pam_succeed_if.so uid >= 1000 user ingroup wheel\n"+adoptDeny+"account required pam_permit.so\n", sessions), "GPW-120", false},
		"use_uid tests sshd":                    {stack("account sufficient pam_succeed_if.so use_uid uid < 1000\n"+adoptDeny, sessions), "GPW-120", false},
		"admin group by succeed_if":             {stack("account sufficient pam_succeed_if.so user ingroup wheel\n"+adoptDeny, sessions), "", false},
		"localuser skips for directory users":   {stack("account [success=ignore default=1] pam_localuser.so\n"+adoptDeny+"account required pam_permit.so\n", sessions), "GPW-120", false},
		"unknown module with ignore":            {stack("account [success=ok ignore=1 default=bad] pam_magic.so\n"+adoptDeny+"account required pam_permit.so\n", sessions), "", true},
		"options of each adopt line":            {stack(baseStack+"account [default=ignore] pam_slurm_adopt.so action_adopt_failure=deny action_generic_failure=deny\n"+strings.TrimSpace(adoptDeny)+" action_no_jobs=ignore\n", sessions), "GPW-120", false},
		"the first default wins":                {stack("account [default=ignore success=ok default=bad] pam_slurm_adopt.so action_adopt_failure=deny action_generic_failure=deny\naccount required pam_permit.so\n", sessions), "GPW-120", false},
		"brackets around an argument":           {stack(baseStack+"account required pam_slurm_adopt.so [action_no_jobs=ignore] action_adopt_failure=deny action_generic_failure=deny\n", sessions), "GPW-120", false},
		"listfile onerr=succeed":                {stack("account sufficient pam_listfile.so item=user sense=allow onerr=succeed file=/etc/admins\n"+adoptDeny, sessions), "", true},
		"nologin done on ignore":                {stack("account [ignore=done default=bad] pam_nologin.so\n"+adoptDeny, sessions), "", false},
		"upper case in brackets":                {stack(baseStack+"account [SUCCESS=OK DEFAULT=IGNORE] pam_slurm_adopt.so action_adopt_failure=deny action_generic_failure=deny\n", sessions), "", true},
		"access list is the only gate":          {stack(baseStack+"account required pam_access.so\n"+strings.TrimSpace(adoptDeny)+" action_no_jobs=ignore\n", sessions, "access.conf", "+:(tenant):ALL\n-:ALL:ALL\n"), "GPW-120", false},
		"outside the job for a listed group":    {stack(baseStack+"account required pam_access.so\n"+adoptDeny, sessions+"-session optional pam_systemd.so\n", "access.conf", "+:(tenant):ALL\n-:ALL:ALL\n"), "GPW-121", false},
		"nothing about ssh":                     {map[string]string{"cgroup.conf": "ConstrainDevices=yes\n"}, "", false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			ids, incomplete := sshScan(t, c.files)
			if strings.Join(ids, " ") != c.want || incomplete != c.incomplete {
				t.Errorf("findings %q incomplete %v, want %q %v", ids, incomplete, c.want, c.incomplete)
			}
		})
	}
}

// A link out of the saved folder would read a file of the machine that scans.
func TestSlurmSSHLinks(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "sshd")
	if err := os.WriteFile(outside, []byte(baseStack+adoptDeny), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "pam.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sshd_config"), []byte(sshdOK), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "pam.d", "sshd")); err != nil {
		t.Fatal(err)
	}
	res, err := collect.SlurmFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := rules.DefaultSlurm()
	if err != nil {
		t.Fatal(err)
	}
	notes := rules.SSHNotes(rs, res.Resources, rules.Options{Platform: rules.PlatformSlurm})
	if !slices.ContainsFunc(notes, func(s rules.Skip) bool { return strings.Contains(s.Detail, "leads out of the folder") }) {
		t.Errorf("notes %+v", notes)
	}
}

// The files of a Rocky Linux 9 node as the packages install them, untouched.
func TestSlurmSSHStockRocky(t *testing.T) {
	stock := map[string]string{}
	root := filepath.Join("testdata", "rocky9")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		name, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		stock[filepath.ToSlash(name)] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	with := func(name, old, new string) map[string]string {
		m := maps.Clone(stock)
		if !strings.Contains(m[name], old) {
			t.Fatalf("%s has no %q", name, old)
		}
		m[name] = strings.Replace(m[name], old, new, 1)
		return m
	}
	const include = "account    include      password-auth\n"
	adopt := with("pam.d/sshd", include, include+"-account    required     pam_slurm_adopt.so action_adopt_failure=deny action_generic_failure=deny\n")
	noSystemd := maps.Clone(adopt)
	noSystemd["pam.d/password-auth"] = with("pam.d/password-auth", "-session     optional      pam_systemd.so\n", "")["pam.d/password-auth"]

	for name, c := range map[string]struct {
		files map[string]string
		want  string
	}{
		"as installed":                    {stock, "GPW-120"},
		"pam_slurm_adopt added":           {adopt, "GPW-121"},
		"pam_slurm_adopt, no pam_systemd": {noSystemd, ""},
	} {
		t.Run(name, func(t *testing.T) {
			ids, incomplete := sshScan(t, c.files)
			if strings.Join(ids, " ") != c.want || incomplete {
				t.Errorf("findings %q incomplete %v, want %q", ids, incomplete, c.want)
			}
		})
	}
}

// --ssh-admins names the groups that may log in without a job.
func TestSlurmSSHAdmins(t *testing.T) {
	dir := t.TempDir()
	for name, data := range map[string]string{
		"sshd_config": sshdOK,
		"pam.d/sshd":  baseStack + "account required pam_access.so\n" + sessions,
		"access.conf": "+:(wheel):ALL\n-:ALL:ALL\n",
	} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rs, err := rules.DefaultSlurm()
	if err != nil {
		t.Fatal(err)
	}
	for admins, want := range map[string]bool{"": true, "ops": true, "wheel": false} {
		res, err := collect.SlurmFromDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		collect.SetSSHAdmins(res, []string{admins})
		got := slices.ContainsFunc(rules.EvaluateFor(rs, res.Resources, rules.PlatformSlurm),
			func(f rules.Finding) bool { return f.RuleID == "GPW-120" })
		if got != want {
			t.Errorf("admins %q: GPW-120 %v, want %v", admins, got, want)
		}
	}
}

// Names from the files reach the report without control characters.
func TestSlurmSSHControlCharacters(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "pam.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"sshd_config": sshdOK,
		"pam.d/sshd":  "account include \x1b[2Jgone\naccount sufficient pam_\x1b[31m.so\n" + adoptDeny,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := collect.SlurmFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := rules.DefaultSlurm()
	if err != nil {
		t.Fatal(err)
	}
	notes := rules.SSHNotes(rs, res.Resources, rules.Options{Platform: rules.PlatformSlurm})
	if len(notes) == 0 {
		t.Fatal("no notes")
	}
	for _, n := range notes {
		if strings.ContainsRune(n.Detail, 0x1b) {
			t.Errorf("escape in %q", n.Detail)
		}
	}
}

// Whether the lists are the gate is decided by what the stack does: they name
// admins only where a user with a job and on none of them gets in.
func TestSlurmSSHListGate(t *testing.T) {
	const (
		tenants = "+:(tenant):ALL\n-:ALL:ALL\n"
		access  = "account required pam_access.so\n"
		sss     = "account [success=ignore default=1] pam_sss.so\n"
		permit  = "account required pam_permit.so\n"
		both    = "account required pam_succeed_if.so user ingroup grpa\naccount required pam_succeed_if.so user ingroup grpb\n"
		file    = "account required pam_listfile.so item=group sense=allow onerr=fail file=/etc/tl\n"
	)
	optional := strings.Replace(adoptDeny, "required", "optional", 1)
	for name, c := range map[string]struct {
		account, access string
		open, unjudged  bool
	}{
		"optional adopt, access list":        {optional + access, tenants, true, false},
		"access list, optional adopt":        {access + optional, tenants, true, false},
		"access list, sufficient adopt":      {access + strings.Replace(adoptDeny, "required", "sufficient", 1), tenants, true, false},
		"optional adopt, succeed_if":         {"account required pam_succeed_if.so user ingroup tenant\n" + optional, "", true, false},
		"optional adopt, listfile":           {file + optional, "", false, true},
		"required adopt, access list":        {access + adoptDeny, tenants, false, false},
		"required adopt, listfile":           {file + adoptDeny, "", false, false},
		"two groups":                         {both, "", true, false},
		"two groups and adopt":               {both + adoptDeny, "", false, false},
		"two access lists":                   {access + "account required pam_succeed_if.so user ingroup other\n", "+:(grpa):ALL\n-:ALL:ALL\n", true, false},
		"sss skips adopt for local users":    {sss + adoptDeny + permit, "", true, false},
		"sss ignores local users":            {strings.Replace(sss, "pam_sss.so", "pam_sss.so ignore_unknown_user", 1) + adoptDeny + permit, "", true, false},
		"stock sss line":                     {"account [default=bad success=ok user_unknown=ignore] pam_sss.so\n" + adoptDeny, "", false, false},
		"env sufficient":                     {"account sufficient pam_env.so\n" + adoptDeny, "", false, false},
		"lastlog may skip adopt":             {"account [success=1 default=ignore] pam_lastlog.so\n" + adoptDeny + permit, "", false, true},
		"lastlog ignore may skip adopt":      {"account [success=ignore default=1] pam_lastlog.so\n" + adoptDeny + permit, "", false, true},
		"ldap may skip adopt":                {strings.Replace(sss, "pam_sss.so", "pam_ldap.so", 1) + adoptDeny + permit, "", false, true},
		"many names, one of them a tenant's": {access, "+:(a) (b) (c) (d) (e) (f) (g) (h) (i) (j) (k) (l) (m) (n) (o) (p) (q) (r) (s) (t) (u) (v) (w) (x) (y) (z) (a1) (b1) (c1) (d1) (e1) (f1) (g1) (tenant):ALL\n-:ALL:ALL\n", true, false},
	} {
		files := map[string]string{"sshd_config": sshdOK, "pam.d/sshd": baseStack + c.account + sessions}
		if c.access != "" {
			files["access.conf"] = c.access
		}
		ids, incomplete := sshScan(t, files)
		if slices.Contains(ids, "GPW-120") != c.open || (c.unjudged && !incomplete) || (!c.unjudged && !c.open && incomplete) {
			t.Errorf("%s: %v incomplete=%t", name, ids, incomplete)
		}
	}
}

// pam_deny gives session_err in a session, not the auth_err of its other
// functions.
func TestSlurmSSHSessionDeny(t *testing.T) {
	ids, _ := sshScan(t, map[string]string{"sshd_config": sshdOK, "pam.d/sshd": baseStack + adoptDeny +
		"session [auth_err=done perm_denied=done] pam_deny.so\nsession required pam_systemd.so\n"})
	if !slices.Contains(ids, "GPW-121") {
		t.Errorf("%v", ids)
	}
}

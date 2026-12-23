// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package attest checks hardware attestation evidence offline: an AMD SEV-SNP
// report and an NVIDIA attestation token, both against a nonce issued here. It
// makes no network connection.
//
// Everything in the evidence is untrusted data. An item is verified only when
// the check ran and passed. Anything missing, unknown or unreadable ends as
// failed or not judged. The one exception is the two OCSP freshness claims,
// which NVIDIA's service does not send: they are listed as not checked.
package attest

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/gustcol/gpuwarden/pkg/collect"
)

// Status is what a check ended as.
type Status string

const (
	Verified   Status = "verified"
	Failed     Status = "failed"
	NotJudged  Status = "not judged"
	NotChecked Status = "not checked" // nobody asked for it
)

// Level is the evidence level of an item that rests on signed evidence.
const Level = "proven by attestation"

// AnchorLevel is the level of a token item: it rests on the certificate the
// operator named, which this program cannot tell from a home-made one.
const AnchorLevel = "signed under the anchor you gave"

// File is one file that was read, so a saved result can be tied to its input.
type File struct {
	Role   string `json:"role"`
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// Item is one check.
type Item struct {
	ID     string `json:"id"`
	Status Status `json:"status"`
	Reason string `json:"reason"`
	Detail string `json:"detail"`
	Level  string `json:"level,omitempty"`
}

// Section holds the checks on one piece of evidence.
type Section struct {
	Kind  string `json:"kind"` // "sev-snp" or "nvidia-token"
	Items []Item `json:"items"`
}

// Result is the outcome of one verification.
type Result struct {
	Result      string    `json:"result"` // "verified", "failed" or "incomplete"
	ExitCode    int       `json:"exitCode"`
	CheckedAt   string    `json:"checkedAt"`
	NonceIssued string    `json:"nonceIssued,omitempty"`
	Files       []File    `json:"files"`
	Evidence    []Section `json:"evidence"`
	NotShown    []string  `json:"notShown"`
}

// NotShown is part of every result, whatever the checks found.
var NotShown = []string{
	"that your workload runs inside the guest this evidence describes",
	"that the GPU in the token belongs to the guest in the report",
	"that the evidence was not relayed from another genuine machine",
	"protection against known physical attacks on this hardware, such as memory bus interposers",
	"whether a certificate was revoked since it was issued: no revocation list is read",
}

// Input names the files to check. SNPReport and Token are optional, but one of
// them or a policy section must ask for something.
type Input struct {
	NonceFile  string
	SNPReport  string
	CertPaths  []string // files, or folders of .pem, .crt, .cer and .der files
	Token      string
	NVIDIAKeys string // saved JWKS
	NVIDIARoot string // the trust anchor the operator chose
	Policy     Policy
	// MaxAge, when not 0, replaces the default of one hour, longer or shorter.
	// It can only tighten a maxAge the policy sets.
	MaxAge time.Duration
	Now    time.Time
	// AMDRoots replaces the pinned AMD roots. Only tests set it.
	AMDRoots []AMDRoot
}

const (
	defaultMaxAge = time.Hour
	clockSkew     = time.Minute
)

// Verify runs every check that the input asks for.
func Verify(in Input) Result {
	res := Result{Evidence: []Section{}, NotShown: NotShown, CheckedAt: in.Now.UTC().Format(time.RFC3339), Files: []File{}}
	nonce, nonceErr := loadNonce(in.NonceFile, &res.Files)
	if in.Policy.file != nil {
		res.Files = append(res.Files, *in.Policy.file)
	}
	if nonceErr == nil {
		res.NonceIssued = nonce.Issued.UTC().Format(time.RFC3339)
	}
	maxAge := defaultMaxAge
	switch limit := in.Policy.maxAge; {
	case limit > 0 && in.MaxAge > 0:
		maxAge = min(limit, in.MaxAge)
	case limit > 0:
		maxAge = limit
	case in.MaxAge > 0:
		maxAge = in.MaxAge
	}
	run := runContext{now: in.Now, nonce: nonce, nonceErr: nonceErr, maxAge: maxAge, files: &res.Files}

	switch {
	case in.SNPReport != "":
		res.Evidence = append(res.Evidence, verifySNPFiles(run, in))
	case in.Policy.SNP != nil:
		res.Evidence = append(res.Evidence, missing("sev-snp", "the policy has an snp section and no SEV-SNP report was given"))
	}
	switch {
	case in.Token != "":
		res.Evidence = append(res.Evidence, verifyTokenFiles(run, in))
		res.NotShown = append(slices.Clone(NotShown),
			"that the certificate given with --nvidia-root is NVIDIA's: no NVIDIA root is built in",
			"whether the GPU's confidential computing mode is on: no claim in NVIDIA's guide says so")
	case in.Policy.NVIDIA != nil:
		res.Evidence = append(res.Evidence, missing("nvidia-token", "the policy has an nvidia section and no token was given"))
	}
	res.conclude()
	return res
}

func missing(kind, why string) Section {
	return Section{Kind: kind, Items: []Item{{ID: "evidence", Status: NotJudged, Reason: "missing", Detail: why}}}
}

// conclude sets the result and the exit code. Success is the last case: it
// needs at least one verified item and nothing failed or left unjudged.
func (r *Result) conclude() {
	var verified, failed, unjudged int
	for _, s := range r.Evidence {
		for _, it := range s.Items {
			switch it.Status {
			case Verified:
				verified++
			case Failed:
				failed++
			case NotChecked:
			default:
				unjudged++
			}
		}
	}
	switch {
	case failed > 0:
		r.Result, r.ExitCode = "failed", 1
	case unjudged > 0 || verified == 0:
		r.Result, r.ExitCode = "incomplete", 3
	default:
		r.Result, r.ExitCode = "verified", 0
	}
}

type runContext struct {
	now      time.Time
	nonce    Nonce
	nonceErr error
	maxAge   time.Duration
	files    *[]File // what was read, may be nil
}

// read is readFile that records what it read.
func (run runContext) read(role, path string, limit int) ([]byte, error) {
	data, err := readFile(path, limit)
	if err == nil {
		record(run.files, role, path, data)
	}
	return data, err
}

func record(files *[]File, role, path string, data []byte) {
	if files != nil {
		sum := sha256.Sum256(data)
		*files = append(*files, File{Role: role, Name: filepath.Base(path), SHA256: hex.EncodeToString(sum[:])})
	}
}

// checks collects the items of one section.
type checks struct{ Section }

func (c *checks) add(id string, st Status, reason, format string, args ...any) {
	c.Items = append(c.Items, Item{ID: id, Status: st, Reason: reason, Detail: fmt.Sprintf(format, args...)})
}

// kindToken is the Kind of the token section.
const kindToken = "nvidia-token"

// proven records a check that passed on a statement in the signed evidence.
func (c *checks) proven(id, format string, args ...any) {
	c.add(id, Verified, "ok", format, args...)
	level := Level
	if c.Kind == kindToken {
		level = AnchorLevel
	}
	c.Items[len(c.Items)-1].Level = level
}

func (c *checks) fail(id, reason, format string, args ...any) {
	c.add(id, Failed, reason, format, args...)
}

func (c *checks) unjudged(id, reason, format string, args ...any) {
	c.add(id, NotJudged, reason, format, args...)
}

func (c *checks) skip(id, reason, format string, args ...any) {
	c.add(id, NotChecked, reason, format, args...)
}

// finish takes back every "verified" that rests on a signed statement when one
// of the gates (signature, chain, nonce and the like) did not pass: a claim in
// evidence that nobody can trust, or that is not about our nonce, proves
// nothing.
func (c *checks) finish(gates ...string) Section {
	var broken []string
	for _, g := range gates {
		passed := false
		for _, it := range c.Items {
			if it.ID != g {
				continue
			}
			passed = it.Status == Verified
			if !passed {
				break
			}
		}
		if !passed {
			broken = append(broken, g)
		}
	}
	if len(broken) > 0 {
		for i := range c.Items {
			it := &c.Items[i]
			if it.Status == Verified && !slices.Contains(gates, it.ID) {
				it.Status, it.Reason, it.Level = NotJudged, "rests-on-unverified-evidence", ""
				it.Detail += fmt.Sprintf(" (not counted: %v did not pass)", broken)
			}
			if it.Status == Verified {
				it.Level = ""
			}
		}
	}
	return c.Section
}

// age records whether the nonce file is usable and how old it is.
func (c *checks) age(run runContext) {
	switch {
	case run.nonceErr != nil:
		c.unjudged("age", "nonce-unreadable", "%s", printable(run.nonceErr.Error()))
	case run.nonce.Issued.After(run.now.Add(clockSkew)):
		c.fail("age", "nonce-from-the-future", "the nonce was issued at %s, after the time of this check", run.nonce.Issued.UTC().Format(time.RFC3339))
	case run.now.Sub(run.nonce.Issued) > run.maxAge:
		c.fail("age", "too-old", "the nonce was issued %s ago, more than the %s allowed", run.now.Sub(run.nonce.Issued).Round(time.Second), run.maxAge)
	default:
		c.add("age", Verified, "ok", "checked %s after the nonce was issued (at most %s allowed)", max(0, run.now.Sub(run.nonce.Issued)).Round(time.Second), run.maxAge)
	}
}

// printable makes a text that may hold evidence data safe to print.
func printable(s string) string {
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return collect.Escaped(s)
}

// value quotes a name or value from the evidence.
func value(s string) string {
	if len(s) > 100 {
		s = s[:100] + "..."
	}
	return collect.Quoted(s)
}

// readFile reads a regular file of at most limit bytes.
func readFile(path string, limit int) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}
	return data, nil
}

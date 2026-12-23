// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"strings"
	"testing"
)

const sample = `# Changelog

## Unreleased

### Added

- Something for later.

## 0.2.0 - 2026-03-01

### Added

- A new rule, see [the guide](docs/GUIDE.md#rules) and [SemVer](https://semver.org).

## 0.2.0-rc.1 - 2026-02-20

- First try.

## 0.1.0 - 2026-01-31

- First release.
`

func TestReleaseSection(t *testing.T) {
	text, err := releaseSection(sample, "v0.2.0")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(text, "### Added\n") || !strings.Contains(text, "A new rule") ||
		strings.Contains(text, "First") || strings.Contains(text, "later") {
		t.Errorf("wrong section:\n%s", text)
	}
}

func TestReleaseSectionRefuses(t *testing.T) {
	const head = "# Changelog\n\n## Unreleased\n\n- pending\n\n"
	for name, c := range map[string]struct{ changelog, tag, want string }{
		"no section":             {sample, "v0.3.0", "no section for 0.3.0"},
		"only unreleased":        {head, "v0.1.0", "no section"},
		"prerelease needs own":   {head + "## 0.1.0 - 2026-01-31\n\n- a\n", "v0.1.0-rc.1", "newer"},
		"no date":                {head + "## 0.1.0\n\n- a\n", "v0.1.0", "needs a date"},
		"impossible date":        {head + "## 0.1.0 - 2026-02-30\n\n- a\n", "v0.1.0", "not a date"},
		"not released heading":   {head + "## 0.1.0 (not released yet)\n\n- a\n", "v0.1.0", "not released yet"},
		"not released in text":   {head + "## 0.1.0 - 2026-01-31\n\nNot released yet.\n", "v0.1.0", "not released yet"},
		"empty":                  {head + "## 0.1.0 - 2026-01-31\n\n## 0.0.1 - 2026-01-01\n\n- a\n", "v0.1.0", "is empty"},
		"only subsections":       {head + "## 0.1.0 - 2026-01-31\n\n### Added\n\n<!-- soon -->\n", "v0.1.0", "is empty"},
		"newer listed":           {sample, "v0.1.0", "newer"},
		"newer than prerelease":  {sample, "v0.2.0-rc.1", "newer"},
		"twice":                  {head + "## 0.1.0 - 2026-01-31\n\n- a\n\n## 0.1.0 - 2026-01-30\n\n- b\n", "v0.1.0", "more than one"},
		"unreadable heading":     {head + "## Next - 2026-01-31\n\n- a\n", "v0.1.0", "not a version heading"},
		"version with leading v": {head + "## v0.1.0 - 2026-01-31\n\n- a\n", "v0.1.0", "not a version heading"},
	} {
		_, err := releaseSection(c.changelog, c.tag)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want %q", name, err, c.want)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	// The order from the SemVer specification, plus numbers that sort wrong as text.
	ordered := []string{"0.9.0", "0.10.0", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta",
		"1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.9", "1.0.10", "2.0.0"}
	for i, a := range ordered {
		for j, b := range ordered {
			got := compareVersions(a, b)
			if (i < j && got >= 0) || (i > j && got <= 0) || (i == j && got != 0) {
				t.Errorf("compareVersions(%s, %s) = %d", a, b, got)
			}
		}
	}
}

func TestReleaseNotesLinks(t *testing.T) {
	notes, err := releaseNotes(sample, "v0.2.0")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"(" + repoURL + "/blob/v0.2.0/docs/GUIDE.md#rules)",
		"(https://semver.org)",
		"(" + repoURL + "/blob/v0.2.0/docs/RELEASING.md#verify-a-download)",
	} {
		if !strings.Contains(string(notes), want) {
			t.Errorf("notes lack %s:\n%s", want, notes)
		}
	}
}

// The committed changelog keeps its Unreleased section on top, and every
// version heading can be read.
func TestCommittedChangelog(t *testing.T) {
	data, err := os.ReadFile("../../" + changelogFile)
	if err != nil {
		t.Fatal(err)
	}
	first := ""
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "## ") {
			continue
		}
		if first == "" {
			first = line
			continue
		}
		fields := strings.Fields(line)
		if !tagVersion.MatchString("v" + fields[1]) {
			t.Errorf("%q is not a version heading", line)
		}
	}
	if first != "## Unreleased" {
		t.Errorf("the first section is %q, want \"## Unreleased\"", first)
	}
}

// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// The links of README.md, docs/ and site/ that point into this repository have
// to lead to a file that is there, and to a heading or id that is in it. Links
// elsewhere are not fetched.

var (
	mdFence  = regexp.MustCompile("(?ms)^[ \t]*(```|~~~).*?^[ \t]*(```|~~~)[ \t]*$")
	mdCode   = regexp.MustCompile("`[^`\n]*`")
	mdLink   = regexp.MustCompile(`\]\(\s*<?([^()\s>]*(?:\([^()\s]*\)[^()\s>]*)*)>?(?:\s+"[^"]*")?\s*\)`)
	mdRef    = regexp.MustCompile(`(?m)^ {0,3}\[[^\]]+\]:\s*<?([^\s>]+)`)
	htmlLink = regexp.MustCompile(`\b(?:href|src|srcset)="([^"]*)"`)
	htmlID   = regexp.MustCompile(`\b(?:id|name)="([^"]+)"`)
	mdHead   = regexp.MustCompile(`(?m)^ {0,3}#{1,6}[ \t]+(.*?)[ \t#]*$`)
	mdText   = regexp.MustCompile(`!?\[([^\]]*)\]\([^)]*\)|<[^>]+>`)
)

// Addresses that are this repository or its website.
var ownAddresses = []struct{ prefix, folder string }{
	{"https://github.com/gustcol/gpuwarden/blob/main/", ""},
	{"https://github.com/gustcol/gpuwarden/tree/main/", ""},
	{"https://raw.githubusercontent.com/gustcol/gpuwarden/main/", ""},
	{"https://www.gpuwarden.com/", "site/"},
}

// slug is the anchor GitHub gives a heading.
func slug(heading string) string {
	heading = mdText.ReplaceAllString(heading, "$1")
	var b strings.Builder
	for _, r := range strings.ToLower(heading) {
		switch {
		case r == ' ':
			b.WriteByte('-')
		case r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsNumber(r):
			b.WriteRune(r)
		}
	}
	return b.String()
}

// anchors are what a "#" after the name of the file can lead to.
func anchors(file, text string) map[string]bool {
	ids := map[string]bool{}
	if strings.HasSuffix(file, ".md") {
		text = mdFence.ReplaceAllString(text, "")
		seen := map[string]int{}
		for _, m := range mdHead.FindAllStringSubmatch(text, -1) {
			s := slug(m[1])
			if n := seen[s]; n > 0 {
				ids[s+"-"+strconv.Itoa(n)] = true
			} else {
				ids[s] = true
			}
			seen[s]++
		}
		text = mdCode.ReplaceAllString(text, "")
	}
	for _, m := range htmlID.FindAllStringSubmatch(text, -1) {
		ids[m[1]] = true
	}
	return ids
}

func linksOf(file, text string) []string {
	var found []*regexp.Regexp
	if strings.HasSuffix(file, ".md") {
		text = mdCode.ReplaceAllString(mdFence.ReplaceAllString(text, ""), "x")
		found = []*regexp.Regexp{mdLink, mdRef, htmlLink}
	} else {
		found = []*regexp.Regexp{htmlLink}
	}
	var out []string
	for _, re := range found {
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			out = append(out, m[1])
		}
	}
	return out
}

// brokenLinks checks the links of one file of the repository at root. file is
// a slash separated path below it.
func brokenLinks(root, file string) (broken []string, checked int, err error) {
	read := func(name string) (string, error) {
		b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		return string(b), err
	}
	text, err := read(file)
	if err != nil {
		return nil, 0, err
	}
	for _, link := range linksOf(file, text) {
		// A link a script puts together can't be followed here.
		if strings.Contains(link, "${") {
			continue
		}
		target, dir := link, path.Dir(file)
		for _, own := range ownAddresses {
			if rest, ok := strings.CutPrefix(link, own.prefix); ok {
				target, dir = own.folder+rest, "."
				if own.folder != "" && (rest == "" || strings.HasPrefix(rest, "#")) {
					target = own.folder + "index.html" + rest
				}
				break
			}
		}
		u, err := url.Parse(target)
		if err != nil {
			broken = append(broken, link+" (not a URL)")
			continue
		}
		if u.Scheme != "" || u.Host != "" {
			continue
		}
		checked++
		name := file
		if u.Path != "" {
			name = path.Join(dir, u.Path)
		}
		if name == ".." || strings.HasPrefix(name, "../") || path.IsAbs(name) {
			// Relative links of GitHub such as ../../issues leave the files.
			broken = append(broken, link+" (leaves the repository)")
			continue
		}
		st, err := os.Stat(filepath.Join(root, filepath.FromSlash(name)))
		// The website serves roadmap.html as /roadmap.
		if err != nil && strings.HasPrefix(name, "site/") {
			if st, err = os.Stat(filepath.Join(root, filepath.FromSlash(name+".html"))); err == nil {
				name += ".html"
			}
		}
		if err != nil {
			broken = append(broken, link+" (no such file)")
			continue
		}
		if u.Fragment == "" || st.IsDir() || !(strings.HasSuffix(name, ".md") || strings.HasSuffix(name, ".html")) {
			continue
		}
		body, err := read(name)
		if err != nil {
			return nil, 0, err
		}
		if !anchors(name, body)[u.Fragment] {
			broken = append(broken, link+" (no such heading or id)")
		}
	}
	return broken, checked, nil
}

func TestRepositoryLinks(t *testing.T) {
	const root = "../.."
	files := []string{"README.md"}
	for _, folder := range []string{"docs", "site"} {
		err := filepath.WalkDir(filepath.Join(root, folder), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !(strings.HasSuffix(p, ".md") || strings.HasSuffix(p, ".html")) {
				return err
			}
			rel, err := filepath.Rel(root, p)
			files = append(files, filepath.ToSlash(rel))
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	total := 0
	for _, file := range files {
		broken, checked, err := brokenLinks(root, file)
		if err != nil {
			t.Fatal(err)
		}
		total += checked
		for _, b := range broken {
			t.Errorf("%s: %s", file, b)
		}
	}
	// A change to the patterns above that finds nothing must not pass.
	if total < 200 {
		t.Errorf("only %d links checked in %d files", total, len(files))
	}
}

func TestBrokenLinksAreFound(t *testing.T) {
	root := t.TempDir()
	for name, text := range map[string]string{
		"a.md": "# One `code` (two), [three](b.md)\n\n## Same\n\n## Same\n\n" +
			"[ok](#one-code-two-three) [ok](#same-1) [ok](site/) [ok](https://example.com/no)\n" +
			"`[not a link](nope.md)`\n\n```\n# not a heading\n[nor this](nope.md)\n```\n" +
			"[gone](gone.md) [anchor](#not-a-heading) [other](b.md#nothing) [up](../x.md)\n" +
			"[own](https://github.com/gustcol/gpuwarden/blob/main/gone.go)\n" +
			"[web](https://www.gpuwarden.com/roadmap) [web](https://www.gpuwarden.com/#top) [web](https://www.gpuwarden.com/#no)\n",
		"b.md":              "text\n",
		"site/index.html":   `<header id="top"><a href="roadmap.html">x</a><img src="no.png"><a href="${x}">y</a>`,
		"site/roadmap.html": `<p>`,
	} {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for file, want := range map[string][]string{
		"a.md": {"gone.md", "#not-a-heading", "b.md#nothing", "../x.md",
			"https://github.com/gustcol/gpuwarden/blob/main/gone.go", "https://www.gpuwarden.com/#no"},
		"site/index.html": {"no.png"},
	} {
		broken, _, err := brokenLinks(root, file)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, b := range broken {
			link, _, _ := strings.Cut(b, " (")
			got = append(got, link)
		}
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("%s: %q, want %q", file, broken, want)
		}
	}
}

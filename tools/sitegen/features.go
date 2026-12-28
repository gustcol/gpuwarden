// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// features is docs/features.json: what GPUWarden does, in plain words.
type features struct {
	Groups     []featureGroup `json:"groups"`
	Coming     []coming       `json:"coming"`
	Detections []detection    `json:"detections"`
}

// coming is a question that an open item of docs/roadmap.json will answer.
type coming struct {
	Item     string `json:"item"` // id in docs/roadmap.json
	Question string `json:"question"`
	Text     string `json:"text"`
	Status   string `json:"-"` // from the roadmap
}

type featureGroup struct {
	ID       string    `json:"id"`
	Title    string    `json:"title"`
	Intro    string    `json:"intro"`
	Features []feature `json:"features"`
}

type feature struct {
	Title string `json:"title"`
	Text  string `json:"text"`
	// Limit is what the feature cannot see or where it was not tried.
	Limit   string `json:"limit"`
	Doc     string `json:"doc"`     // a file in docs/, with an anchor
	Command string `json:"command"` // one line to try
	Since   string `json:"since"`   // the release that brought it, for new ones
}

type detection struct {
	ID       string `json:"id"`
	LooksFor string `json:"looksFor"`
}

func parseFeatures(data []byte) (features, error) {
	var f features
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return f, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return f, errors.New("extra data after the features object")
	}
	if len(f.Groups) == 0 || len(f.Detections) == 0 {
		return f, errors.New("needs groups and detections")
	}
	seen := map[string]bool{}
	for _, g := range f.Groups {
		if g.ID == "" || g.Title == "" || g.Intro == "" || len(g.Features) == 0 {
			return f, fmt.Errorf("group %q needs an id, a title, an intro and features", g.ID)
		}
		if seen[g.ID] {
			return f, fmt.Errorf("group id %q is used twice", g.ID)
		}
		seen[g.ID] = true
		for _, x := range g.Features {
			if x.Title == "" || x.Text == "" || x.Doc == "" {
				return f, fmt.Errorf("feature %q in group %q needs a title, a text and a doc", x.Title, g.ID)
			}
		}
	}
	for _, c := range f.Coming {
		if c.Item == "" || c.Question == "" || c.Text == "" {
			return f, fmt.Errorf("coming item %q needs an item, a question and a text", c.Item)
		}
	}
	for _, d := range f.Detections {
		if d.ID == "" || d.LooksFor == "" {
			return f, fmt.Errorf("detection %q needs an id and looksFor", d.ID)
		}
		if seen[d.ID] {
			return f, fmt.Errorf("detection %q is listed twice", d.ID)
		}
		seen[d.ID] = true
	}
	return f, nil
}

// comingNext gives each question the status its item has on the roadmap. An item
// that is done drops out. One that is not being built or next is an error, so
// that the page promises nothing the roadmap has put off.
func comingNext(list []coming, plan roadmap) ([]coming, error) {
	status := map[string]string{}
	for _, p := range plan.Phases {
		for _, it := range p.Items {
			status[it.ID] = it.Status
		}
	}
	var out []coming
	for _, c := range list {
		switch status[c.Item] {
		case "done":
			continue
		case "active":
			c.Status = "Being built"
		case "next":
			c.Status = "Up next"
		case "":
			return nil, fmt.Errorf("coming item %q is not on the roadmap", c.Item)
		default:
			return nil, fmt.Errorf("coming item %q is %q on the roadmap", c.Item, status[c.Item])
		}
		out = append(out, c)
	}
	return out, nil
}

// ruleTopics are the headings of the rule list, with the topics of the
// catalogue (the part after "tenant-isolation/") that belong under each.
var ruleTopics = []struct {
	title  string
	topics []string
}{
	{"GPUs and how they are shared", []string{"gpu", "gpu-sharing", "gpu-partitioning", "gpu-dra", "gpu-access", "node"}},
	{"What a pod may do on its node", []string{"privilege", "process", "ipc", "pod-security", "scc", "identity"}},
	{"Network", []string{"network"}},
	{"Storage", []string{"storage"}},
	{"Roles, quotas and admission", []string{"rbac", "admission", "resources"}},
	{"Confidential computing and encryption", []string{"confidential", "encryption"}},
	{"Versions with known flaws", []string{"patching"}},
}

type ruleGroup struct {
	Title string
	Rules []rules.Rule
}

// ruleGroups sorts every rule of the scan under a heading. A rule whose topic
// has none is an error, so that a new one cannot go missing from the page.
func ruleGroups(all []ruleSet) ([]ruleGroup, error) {
	byTopic := make([]ruleGroup, len(ruleTopics))
	for i, t := range ruleTopics {
		byTopic[i].Title = t.title
	}
	var other []ruleGroup
	listed := map[string]bool{}
	for _, set := range all {
		var own []rules.Rule
		for _, r := range set.rules {
			if listed[r.ID] {
				continue
			}
			listed[r.ID] = true
			if set.title != "" {
				own = append(own, r)
				continue
			}
			i := -1
			if len(r.Controls) > 0 {
				topic := strings.TrimPrefix(r.Controls[0], "tenant-isolation/")
				for j, t := range ruleTopics {
					if slices.Contains(t.topics, topic) {
						i = j
					}
				}
			}
			if i < 0 {
				return nil, fmt.Errorf("rule %s has a topic without a heading: %v", r.ID, r.Controls)
			}
			byTopic[i].Rules = append(byTopic[i].Rules, r)
		}
		if len(own) > 0 {
			i := slices.IndexFunc(other, func(g ruleGroup) bool { return g.Title == set.title })
			if i < 0 {
				other = append(other, ruleGroup{Title: set.title})
				i = len(other) - 1
			}
			other[i].Rules = append(other[i].Rules, own...)
		}
	}
	return append(byTopic, other...), nil
}

var codeSpan = regexp.MustCompile("`([^`]+)`")

// rich escapes text and turns `code` into a code element.
func rich(s string) template.HTML {
	return template.HTML(codeSpan.ReplaceAllString(template.HTMLEscapeString(s), "<code>$1</code>")) //nolint:gosec // escaped on this line
}

var featureTemplates = template.Must(template.New("").Funcs(template.FuncMap{
	"rich": rich,
	"only": func(r rules.Rule) string {
		if len(r.Platforms) == 1 && r.Platforms[0] == rules.PlatformOpenShift {
			return ", OpenShift only"
		}
		return ""
	},
}).Parse(`
{{- define "coming"}}{{if .}}
<section class="band paper" id="coming"><div class="in"><div class="lead"><h2>Coming next</h2><p>Questions we want to answer. None of this is in a release yet. Open one to see where it stands.</p></div>
<div class="soon">{{range .}}
<div><h3><a href="roadmap.html?item={{.Item}}">{{.Question}}</a></h3><p>{{rich .Text}}</p><p class="state">{{.Status}}</p></div>{{end}}
</div><p><a href="roadmap.html">See the whole roadmap</a></p></div></section>{{end}}
{{end -}}
{{define "features"}}{{range .Groups}}
<section class="band group" id="{{.ID}}"><div class="in"><div class="lead"><h2>{{.Title}}</h2><p>{{rich .Intro}}</p></div>
<div class="list">{{range .Features}}
<article><h3>{{.Title}}{{if .Since}} <span class="new">New in {{.Since}}</span>{{end}}</h3><div><p>{{rich .Text}}</p>{{if .Limit}}<p class="limit"><b>Good to know:</b> {{rich .Limit}}</p>{{end}}{{if .Command}}<pre tabindex="0">{{.Command}}</pre>{{end}}<p><a href="https://github.com/gustcol/gpuwarden/blob/main/docs/{{.Doc}}" aria-label="How it works: {{.Title}}">How it works</a></p></div></article>{{end}}
</div></div></section>{{end}}
{{end -}}
{{define "detections"}}{{range .Detections}}
<tr><th scope="row"><code>{{.ID}}</code></th><td>{{.LooksFor}}</td></tr>{{end}}
{{end -}}
{{define "rules"}}{{range .}}
<div class="rules"><h3>{{.Title}} <small>{{len .Rules}}</small></h3><div>{{range .Rules}}
<details><summary><code>{{.ID}}</code><span>{{.Title}}</span><small class="{{.Severity}}">{{.Severity}}{{only .}}</small></summary><p>{{.Remediation}}</p></details>{{end}}
</div></div>{{end}}
{{end}}`))

// replaceBlock puts what the named template gives between <!--name--> and
// <!--end name-->.
func replaceBlock(page []byte, name string, data any) ([]byte, error) {
	start, end := []byte("<!--"+name+"-->"), []byte("<!--end "+name+"-->")
	if bytes.Count(page, start) != 1 || bytes.Count(page, end) != 1 {
		return nil, fmt.Errorf("page needs exactly one %s ... %s pair", start, end)
	}
	i, j := bytes.Index(page, start)+len(start), bytes.Index(page, end)
	if j < i {
		return nil, fmt.Errorf("%s comes before %s", end, start)
	}
	var out bytes.Buffer
	if err := featureTemplates.ExecuteTemplate(&out, name, data); err != nil {
		return nil, err
	}
	return slices.Concat(page[:i], out.Bytes(), page[j:]), nil
}

// featuresPage fills site/features.html.
func featuresPage(page []byte, f features, plan roadmap, groups []ruleGroup, count int) ([]byte, error) {
	soon, err := comingNext(f.Coming, plan)
	if err != nil {
		return nil, err
	}
	for _, b := range []struct {
		name string
		data any
	}{{"coming", soon}, {"features", f}, {"detections", f}, {"rules", groups}} {
		if page, err = replaceBlock(page, b.name, b.data); err != nil {
			return nil, err
		}
	}
	return ruleCount(page, count)
}

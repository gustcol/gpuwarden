// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package report

// htmlSrc is the page template. Everything is inline: no external fetches.
// The only script is an optional filter box; the page reads fine without it.
const htmlSrc = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GPUWarden report: {{.R.Source.Location}}</title>
<style>
:root{color-scheme:light dark;--bg:#fff;--fg:#1c2128;--muted:#59636e;--line:#d0d7de;--card:#f6f8fa;--critical:#a40e26;--high:#bc4c00;--medium:#7d6608;--low:#0b5cad;--ns:#57606a;--warn-bg:#fff4d6;--warn-line:#c78b00}
@media (prefers-color-scheme:dark){:root{--bg:#0d1117;--fg:#e6edf3;--muted:#9198a1;--line:#30363d;--card:#161b22;--critical:#ff7b72;--high:#ffa657;--medium:#e3b341;--low:#79c0ff;--ns:#8b949e;--warn-bg:#3a2d08;--warn-line:#d29922}}
*{box-sizing:border-box}
body{margin:0;padding:1.5rem;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1200px;margin:0 auto}
h1{margin:0 0 .25rem;font-size:1.6rem}
h2{margin:2rem 0 .5rem;font-size:1.2rem;border-bottom:1px solid var(--line);padding-bottom:.25rem}
h3{margin:1.5rem 0 .25rem;font-size:1.05rem}
h4{margin:.75rem 0 .25rem;font-size:.95rem;text-transform:capitalize}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.9em}
dl.meta{display:grid;grid-template-columns:max-content 1fr;gap:.2rem 1rem;margin:.75rem 0}
dl.meta dt{color:var(--muted)}
dl.meta dd{margin:0}
.cards{display:flex;flex-wrap:wrap;gap:.75rem;margin:1rem 0}
.cardbox{flex:1 1 130px;border:1px solid var(--line);border-left-width:6px;border-radius:6px;background:var(--card);padding:.5rem .75rem}
.cardbox .n{font-size:1.8rem;font-weight:700;line-height:1.1}
.cardbox .l{color:var(--muted);text-transform:capitalize}
.sev-critical{--c:var(--critical)}.sev-high{--c:var(--high)}.sev-medium{--c:var(--medium)}.sev-low{--c:var(--low)}.sev-unknown{--c:var(--muted)}
.cardbox{border-left-color:var(--c)}
.sev{color:var(--c);font-weight:700;text-transform:uppercase;font-size:.8em;white-space:nowrap}
.charts{display:flex;flex-wrap:wrap;gap:1.5rem}
.charts figure{margin:0;flex:1 1 480px}
.charts figcaption{font-weight:600;margin-bottom:.25rem}
svg{max-width:100%;height:auto;display:block}
svg text{fill:var(--fg);font:13px system-ui,sans-serif}
svg .bar{fill:var(--c)}
svg .bar-ns{fill:var(--ns)}
.warn{border:1px solid var(--warn-line);background:var(--warn-bg);border-left-width:6px;border-radius:6px;padding:.5rem .75rem;margin:.5rem 0}
.warn strong{font-size:1.02em}
table{width:100%;border-collapse:collapse;margin:.25rem 0 1rem;font-size:.92em}
th,td{border:1px solid var(--line);padding:.35rem .5rem;text-align:left;vertical-align:top}
th{background:var(--card)}
td.wrap{overflow-wrap:anywhere}
.muted{color:var(--muted)}
.tag{display:inline-block;border:1px solid var(--line);border-radius:3px;padding:0 .35rem;font-size:.8em}
.tag.nc{border-color:var(--warn-line);background:var(--warn-bg);font-weight:700}
#filter{display:none;margin:.5rem 0}
#filter input{padding:.3rem .5rem;width:min(30rem,100%);background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:4px}
footer{margin-top:2rem;color:var(--muted);font-size:.85em}
@media print{
body{padding:0;background:#fff;color:#000;font-size:11pt}
:root{--bg:#fff;--fg:#000;--muted:#444;--line:#999;--card:#fff}
#filter{display:none!important}
h2,h3,h4{break-after:avoid}
tr,.cardbox,.warn,figure{break-inside:avoid}
thead{display:table-header-group}
}
</style>
</head>
<body>
<main>
<header>
<h1>GPUWarden report</h1>
<dl class="meta">
<dt>Tool</dt><dd>{{.R.Tool.Name}} {{.R.Tool.Version}}</dd>
<dt>Source</dt><dd>{{.R.Source.Type}}: <span class="mono">{{.R.Source.Location}}</span></dd>
<dt>Platform</dt><dd>{{.R.Platform}} <span class="muted">(decided by {{.R.PlatformSource}})</span></dd>{{if and .R.Scope .R.Scope.SlurmNamespaces}}
<dt>Slurm namespaces</dt><dd>{{range $i, $ns := .R.Scope.SlurmNamespaces}}{{if $i}}, {{end}}{{$ns}}{{end}} <span class="muted">(declared by the operator to hold no Kubernetes tenant; not verified)</span></dd>{{end}}{{if and .R.Scope .R.Scope.PlatformNamespaces}}
<dt>Platform namespaces</dt><dd>{{range $i, $ns := .R.Scope.PlatformNamespaces}}{{if $i}}, {{end}}{{$ns}}{{end}} <span class="muted">(declared by the operator, not counted as tenants)</span></dd>{{end}}{{if and .R.Scope .R.Scope.PlatformSubjects}}
<dt>Platform users and groups</dt><dd>{{range $i, $s := .R.Scope.PlatformSubjects}}{{if $i}}, {{end}}<span class="mono">{{$s}}</span>{{end}} <span class="muted">(declared by the operator, trusted not to write the tenant label; not verified)</span></dd>{{end}}{{if and .R.Scope .R.Scope.TenantGrouping}}{{with .R.Scope.TenantGrouping}}
<dt>Tenant grouping</dt><dd>{{.JoinedNamespaces}} namespace(s) counted with others{{if .Label}}, by label <span class="mono">{{.Label}}</span>{{end}}{{if .Map}}, by the tenant map{{end}}.{{if .LabelNotUsed}} <strong>The label was not used:</strong> {{.LabelNotUsed}}.{{end}}{{if .Removed}} Findings removed by grouping:{{range $id, $n := .Removed}} {{$id}} {{$n}}{{end}}.{{end}}{{if .Unmatched}}<br>Entries of the tenant map that match no tenant namespace:{{range .Unmatched}} <span class="mono">{{.}}</span>{{end}}{{end}}{{range .Tenants}}<br><span class="mono">{{.Name}}</span>: {{range $i, $ns := .Namespaces}}{{if $i}}, {{end}}<span class="mono">{{$ns}}</span>{{end}}{{end}}{{range .Apart}}<br>Kept apart <span class="mono">{{.Namespace}}</span>: {{.Reason}}{{end}}</dd>{{end}}{{end}}
{{with .R.Cluster}}{{if .KubernetesVersion}}<dt>Kubernetes</dt><dd>{{.KubernetesVersion}}</dd>
{{end}}{{if .NodeCount}}<dt>Nodes</dt><dd>{{.NodeCount}}</dd>
{{end}}{{if .GPUOperatorVersion}}<dt>GPU operator</dt><dd>{{.GPUOperatorVersion}}</dd>
{{end}}{{end}}<dt>Scan started</dt><dd><time>{{.R.StartedAt}}</time></dd>
<dt>Scan finished</dt><dd><time>{{.R.FinishedAt}}</time></dd>
<dt>Scanned</dt><dd>{{.R.Summary.Resources}} resources, {{.R.Catalogue.RuleCount}} rules, {{.R.Summary.Findings}} findings</dd>
<dt>Exit codes</dt><dd>
<table aria-label="Exit code meaning" style="width:auto">
<thead><tr><th scope="col">Code</th><th scope="col">Meaning</th></tr></thead>
<tbody>{{range .Exit}}<tr><th scope="row">{{.Code}}</th><td>{{.Meaning}}</td></tr>{{end}}</tbody>
</table>
</dd>
</dl>
</header>

{{if .Unjudged}}<div class="warn" role="alert"><strong>This scan is incomplete.</strong> {{.Unjudged}} rule(s) could not judge a setting they need. A clean result for those rules proves nothing. See Skipped rules below.</div>{{end}}{{if .Missing}}<div class="warn" role="alert"><strong>This scan is incomplete.</strong> {{.Missing}} rule(s) could not run because their input was not readable. A clean result for those rules proves nothing. See Skipped rules below.</div>{{end}}{{if .Inputs}}<div class="warn" role="alert"><strong>This scan is incomplete.</strong> {{len .Inputs}} input(s) were not read, so what they hold was not checked:<ul>{{range .Inputs}}<li><span class="mono">{{.Path}}</span>: {{.Reason}}</li>{{end}}</ul></div>{{end}}{{with .R.SkippedNamespaces}}<div class="warn" role="alert"><strong>Not checked:</strong> {{.Resources}} resource(s) in system namespaces {{range $i, $ns := .Namespaces}}{{if $i}}, {{end}}<span class="mono">{{$ns}}</span>{{end}}.</div>{{end}}

<section aria-labelledby="summary">
<h2 id="summary">Summary</h2>
<div class="cards">
{{range .Cards}}<div class="cardbox {{.Class}}"><div class="n">{{.Count}}</div><div class="l">{{.Severity}}</div></div>
{{end}}</div>
<div class="charts">
<figure>
<figcaption>{{.SevChart.Label}}</figcaption>
<svg role="img" aria-label="{{alt .SevChart}}" viewBox="0 0 {{.SevChart.Width}} {{.SevChart.Height}}" width="{{.SevChart.Width}}" height="{{.SevChart.Height}}">
<title>{{alt .SevChart}}</title>
{{range .SevChart.Rows}}<g class="{{.Class}}"><text x="0" y="{{.TextY}}">{{.Label}}</text><rect class="bar" x="150" y="{{.Y}}" width="{{.Width}}" height="18"></rect><text x="{{.ValueX}}" y="{{.TextY}}">{{.Count}}</text></g>
{{end}}</svg>
</figure>
<figure>
<figcaption>{{.NSChart.Label}}</figcaption>
{{if .NSChart.Rows}}<svg role="img" aria-label="{{alt .NSChart}}" viewBox="0 0 {{.NSChart.Width}} {{.NSChart.Height}}" width="{{.NSChart.Width}}" height="{{.NSChart.Height}}">
<title>{{alt .NSChart}}</title>
{{range .NSChart.Rows}}<g><text x="0" y="{{.TextY}}">{{.Label}}</text><rect class="{{.Class}}" x="150" y="{{.Y}}" width="{{.Width}}" height="18"></rect><text x="{{.ValueX}}" y="{{.TextY}}">{{.Count}}</text></g>
{{end}}</svg>{{else}}<p class="muted">No findings.</p>{{end}}
</figure>
</div>
</section>

<section aria-labelledby="inventory">
<h2 id="inventory">GPU inventory</h2>
{{if .R.Inventory}}<p class="muted">GPU nodes found in this scan. Mode is read from node labels, advertised resources and the device plugin config; the source column says which. Namespaces are tenants with a running pod on the node that asks for a GPU.</p>
<table>
<thead><tr><th scope="col">Node</th><th scope="col">GPU</th><th scope="col">Count</th><th scope="col">Mode</th><th scope="col">Mode source</th><th scope="col">Tenant namespaces</th></tr></thead>
<tbody>
{{range .R.Inventory.Nodes}}<tr><th scope="row" class="mono wrap">{{.Name}}</th><td class="wrap">{{.GPUProduct}}</td><td>{{.GPUCount}} <span class="muted">({{.CountSource}})</span></td><td class="mono">{{.Mode}}</td><td>{{.ModeSource}}</td><td class="mono wrap">{{range $i, $ns := .Namespaces}}{{if $i}}, {{end}}{{$ns}}{{end}}</td></tr>
{{end}}</tbody>
</table>{{else}}<p>No GPU nodes were found in this scan.</p>{{end}}
</section>
{{with .Verify}}
<section aria-labelledby="probes">
<h2 id="probes">Probe results</h2>
<p class="muted">From gpuwarden verify {{.Tool.Version}}, cli {{.CLI}}, platform {{.Platform}}, run {{.RunID}}, started {{.StartedAt}}. {{.Summary.Pass}} pass, {{.Summary.Leak}} leak, {{.Summary.Inconclusive}} inconclusive.</p>
<table>
<thead><tr><th scope="col">Probe</th><th scope="col">Name</th><th scope="col">Verdict</th><th scope="col">Control (broken setup)</th><th scope="col">Isolated setup</th><th scope="col">Reason</th></tr></thead>
<tbody>
{{range .Probes}}<tr><th scope="row" class="mono">{{.ID}}</th><td class="wrap">{{.Name}}</td><td><span class="tag{{if ne (printf "%s" .Verdict) "PASS"}} nc{{end}}">{{.Verdict}}</span></td><td class="wrap">{{with .Broken}}{{.Outcome}}{{if .Detail}}: {{.Detail}}{{end}}{{else}}-{{end}}</td><td class="wrap">{{with .Isolated}}{{.Outcome}}{{if .Detail}}: {{.Detail}}{{end}}{{else}}-{{end}}</td><td class="wrap">{{.Reason}}</td></tr>
{{end}}</tbody>
</table>
</section>
{{end}}
<section aria-labelledby="skipped">
<h2 id="skipped">Skipped rules</h2>
{{if .Skipped}}
<p class="muted">Rules marked <span class="tag nc">not collected</span> did not run because an input could not be read, so the scan is incomplete for them. Rules marked <span class="tag">platform</span> are for the other platform and are informational.</p>
<table>
<thead><tr><th scope="col">Rule</th><th scope="col">Reason</th><th scope="col">Detail</th></tr></thead>
<tbody>
{{range .Skipped}}<tr><th scope="row" class="mono">{{.RuleID}}</th><td>{{if eq .Reason "not-collected"}}<span class="tag nc">not collected</span>{{else}}<span class="tag">{{.Reason}}</span>{{end}}</td><td class="wrap">{{.Detail}}</td></tr>
{{end}}</tbody>
</table>
{{else}}<p>No rules were skipped.</p>{{end}}
</section>

<section aria-labelledby="findings">
<h2 id="findings">Findings</h2>
<div id="filter"><label>Filter findings <input type="search" id="q" placeholder="rule, namespace, name, text"></label></div>
{{if not .Groups}}<p>No findings.</p>{{end}}
{{range .Groups}}<section class="nsgroup">
<h3>Namespace: <span class="mono">{{.Display}}</span> <span class="muted">({{.Count}})</span></h3>
{{range .Severities}}<h4 class="{{.Class}}"><span class="sev">{{.Severity}}</span></h4>
<table>
<thead><tr><th scope="col">Rule</th><th scope="col">Title</th><th scope="col">Kind</th><th scope="col">Namespace</th><th scope="col">Name</th><th scope="col">Message</th><th scope="col">Remediation</th></tr></thead>
<tbody>
{{range .Findings}}<tr class="f"><th scope="row" class="mono">{{.RuleID}}</th><td>{{.Title}}</td><td>{{.Resource.Kind}}</td><td class="mono wrap">{{.Resource.Namespace}}</td><td class="mono wrap">{{.Resource.Name}}</td><td class="wrap">{{if .Unconfirmed}}<span class="tag nc" title="What is missing may be in input that was not read">unconfirmed</span> {{end}}{{.Message}}{{with .DifferingPods}}<br><span class="muted">{{.String}}</span>{{end}}</td><td class="wrap">{{.Remediation}}</td></tr>
{{end}}</tbody>
</table>
{{end}}</section>
{{end}}
</section>

<section aria-labelledby="catalogue">
<h2 id="catalogue">Appendix: rule catalogue</h2>
<p class="muted">{{.R.Catalogue.RuleCount}} rules. </p>
<table>
<thead><tr><th scope="col">Rule</th><th scope="col">Severity</th><th scope="col">Platforms</th><th scope="col">Ran</th><th scope="col">Findings</th><th scope="col">Title</th></tr></thead>
<tbody>
{{range .Catalogue}}<tr><th scope="row" class="mono">{{.ID}}</th><td class="{{.Class}}"><span class="sev">{{.Severity}}</span></td><td>{{.Platform}}</td><td>{{if .Applied}}yes{{else}}no{{end}}</td><td>{{.Findings}}</td><td>{{.Title}}</td></tr>
{{end}}</tbody>
</table>
</section>

<footer>Generated from the gpuwarden JSON report (schemaVersion {{.R.SchemaVersion}}). The JSON report is the stable contract; this page is a view of it.</footer>
</main>
<script>
(function(){
var box=document.getElementById("filter"),q=document.getElementById("q");
if(!box||!q)return;
box.style.display="block";
q.addEventListener("input",function(){
var t=q.value.toLowerCase(),rows=document.querySelectorAll("tr.f");
for(var i=0;i<rows.length;i++){rows[i].style.display=rows[i].textContent.toLowerCase().indexOf(t)<0?"none":"";}
});
})();
</script>
</body>
</html>
`

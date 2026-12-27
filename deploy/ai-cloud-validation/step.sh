#!/bin/sh
# Runs `gpuwarden scan` and prints the JSON that isvctl checks read.
# Exit: 0 nothing failed, 1 finding, 3 incomplete, 2 no result.
#
# The exit code matters: isvctl counts a skipped check as success, and so it
# does for every check of a step that exits 0 without JSON.
set -u

# The answer when there is no result. It is never a pass and never a skip.
die() {
	printf 'gpuwarden step: %s\n' "$1" >&2
	jq -n --arg e "GPUWarden gave no result: $1" '{
		success: false, platform: "unknown", error: $e,
		operations: {no_isolation_finding: {passed: false, error: $e}}
	}' 2>/dev/null ||
		printf '%s\n' '{"success":false,"platform":"unknown","error":"GPUWarden gave no result, and jq could not write the reason","operations":{"no_isolation_finding":{"passed":false,"error":"GPUWarden gave no result"}}}'
	exit 2
}

command -v jq >/dev/null 2>&1 || die "jq is not installed"

report=scan source='' input='' config='' platform='' require_version=''
gpuwarden=${GPUWARDEN:-gpuwarden}
for arg in "$@"; do
	case $arg in
	--report=*) report=${arg#*=} ;;
	--source=*) source=${arg#*=} ;;
	--input=*) input=${arg#*=} ;;
	--config=*) config=${arg#*=} ;;
	--platform=*) platform=${arg#*=} ;;
	--require-version=*) require_version=${arg#*=} ;;
	*) die "unknown argument: $arg" ;;
	esac
done

case $report in
scan) ;;
ib-partitions | ib-keys)
	case $source in
	fabric-dir | ufm-dir) ;;
	*) die "the $report report needs --source=fabric-dir or ufm-dir" ;;
	esac
	;;
*) die "unknown report: $report" ;;
esac

case $source in
live | slurm)
	[ -z "$input" ] || die "--source=$source reads the cluster and takes no --input"
	;;
dir | slurm-dir | fabric-dir | ufm-dir)
	[ -n "$input" ] || die "no --input folder was given"
	[ -d "$input" ] || die "the --input folder does not exist"
	;;
*) die "--source must be dir, live, slurm, slurm-dir, fabric-dir or ufm-dir" ;;
esac
case $source in
dir | live) ;;
*) case $platform in '' | auto) ;; *) die "--platform goes with --source=dir or live" ;; esac ;;
esac

command -v "$gpuwarden" >/dev/null 2>&1 || die "the gpuwarden binary was not found"
version=$("$gpuwarden" version) || die "gpuwarden version did not run"
[ -n "$version" ] || die "gpuwarden version printed nothing"
if [ -n "$require_version" ] && [ "$version" != "$require_version" ]; then
	die "gpuwarden is version $version, and $require_version is required"
fi

tmp=$(mktemp -d) || die "no temporary folder"
trap 'rm -rf "$tmp"' EXIT
trap 'exit 2' HUP INT TERM

# --fail-on low: every finding fails, whatever a config file says.
set -- scan --fail-on low --json "$tmp/report.json"
case $source in
dir) set -- "$@" --dir "$input" ;;
live) set -- "$@" --live ;;
slurm) set -- "$@" --slurm ;;
slurm-dir) set -- "$@" --slurm-dir "$input" ;;
fabric-dir) set -- "$@" --fabric-dir "$input" ;;
ufm-dir) set -- "$@" --ufm-dir "$input" ;;
esac
[ -z "$config" ] || set -- "$@" --config "$config"
[ -z "$platform" ] || set -- "$@" --platform "$platform"

"$gpuwarden" "$@" >/dev/null
rc=$?
case $rc in
0 | 1 | 3) ;;
*) die "gpuwarden scan exited $rc" ;;
esac
[ -s "$tmp/report.json" ] ||
	die "gpuwarden scan exited $rc and wrote no report, for example because the input holds nothing it can read"

# Two files of a UFM collection, read only for the key report. The scan has
# checked them against the collection's manifest, and they hold no key value.
smconf=/dev/null pkeys=/dev/null
if [ "$report" = ib-keys ] && [ "$source" = ufm-dir ]; then
	[ ! -f "$input/ufm-smconf.json" ] || smconf=$input/ufm-smconf.json
	[ ! -f "$input/ufm-pkeys.json" ] || pkeys=$input/ufm-pkeys.json
fi

# Everything from the scanned objects stays data inside jq.
jq -s --arg version "$version" --arg report "$report" --arg source "$source" \
	--argjson rc "$rc" --slurpfile smconf "$smconf" --slurpfile pkeys "$pkeys" '
def check($ok; $why): if $ok then . else error($why) end;
def capped($max):
	if length > $max then .[:$max] + ["and \(length - $max) more"] else . end;
def object:
	.resource | "\(.kind) \(if (.namespace // "") != "" then .namespace + "/" else "" end)\(.name)";
def finding:
	"\(.ruleId) \(.severity) \(object): \(.message)\(if .unconfirmed then " [unconfirmed]" else "" end)";
def findings_text: map(finding) | capped(50) | join("; ");

check(length == 1; "the report is not one JSON document")
| .[0]
| check(type == "object" and .schemaVersion == "1"; "unknown report schema")
| check(.tool.name == "gpuwarden" and .tool.version == $version; "the report is from another tool or version")
| check((.findings | type) == "array" and (.skippedRules | type) == "array"
	and (.summary.resources | type) == "number" and (.catalogue.rules | type) == "array";
	"the report lacks a part")
| check(all(.findings[]; (.ruleId | type) == "string" and (.message | type) == "string"
	and (.resource | type) == "object"); "a finding in the report cannot be read")
| check(($rc != 0 or (.findings | length) == 0) and ($rc != 1 or (.findings | length) > 0);
	"the exit code and the report disagree")

# Incomplete: something was not read, or a setting could not be judged.
| ([ .skippedRules[] | select(.reason == "not-collected") | "\(.ruleId) not run, \(.detail)" ]
	+ [ (.notes // [])[] | select(.reason == "setting-unknown") | "\(.ruleId) setting unknown, \(.detail)" ]
	+ [ (.skippedInputs // [])[] | "input not read: \(.path), \(.reason)" ]
	+ (if .summary.resources == 0 then ["the scan read no object"] else [] end)
	+ (if $rc == 3 then ["gpuwarden exited 3, incomplete"] else [] end)) as $incomplete
# Read but not judged: GPUWarden exits 0, and it is still not a clean result.
| ([ .skippedRules[]
		| select(.reason | IN("not-collected", "platform", "no-claim") | not)
		| "\(.ruleId) \(.reason), \(.detail)" ]
	+ [ (.notes // [])[]
		| select(.reason | IN("setting-unknown", "partition-file") | not)
		| "\(.ruleId) \(.reason), \(.detail)" ]
	# A pattern that matches no namespace leaves no tenant, and the report
	# does not say so.
	+ (if .scope.tenantNamespaces then
		["only namespaces matching \(.scope.tenantNamespaces | join(", ")) were treated as tenants"]
	else [] end)) as $unjudged
| ($incomplete + $unjudged | capped(30) | join("; ")) as $gaps
| (($incomplete | length) == 0) as $complete
| {
	platform: (.platform // "unknown"),
	gpuwarden: {
		version: $version, source: $source,
		resources: .summary.resources, findings: (.findings | length)
	}
} as $out
| (if $report == "scan" then .findings
	elif $report == "ib-partitions" then [.findings[] | select(.ruleId == "GPW-201")]
	else [.findings[] | select(.ruleId == "GPW-202")]
	end) as $hits
| if ($hits | length) > 0 then
	($hits | findings_text) as $text
	| $out + {success: false, error: $text}
	| if $report == "scan" then
		.operations = {no_isolation_finding: {passed: false, error: $text}}
	else . end
elif $report == "scan" then
	$out + if $gaps != "" then {
		success: $complete,
		operations: {no_isolation_finding: {skipped: true, skip_reason: $gaps}}
	} else {
		success: true,
		operations: {no_isolation_finding: {passed: true, message:
			("no finding in \(.summary.resources) objects. This reads settings and is not a test of isolation"
			+ (if .skippedNamespaces then ". \(.skippedNamespaces.resources) objects in system namespaces were not checked" else "" end))}}
	} end
elif $report == "ib-partitions" then
	$out + {
		success: $complete, skipped: true,
		skip_reason: ("GPUWarden found no partition shared between tenants in what it read. That does not show that each tenant has a partition of its own, so this check is never passed"
			+ (if $gaps != "" then ". Not judged: " + $gaps else "" end))
	}
elif $gaps != "" then
	$out + {success: $complete, skipped: true, skip_reason: $gaps}
elif $source != "ufm-dir" then
	$out + {success: true, skipped: true, skip_reason:
		"a scan of OpenSM files reports weak keys but does not say which keys are set"}
else
	([ $pkeys[0] // {} | keys[] | ascii_downcase
		| select(. != "0x7fff" and . != "0xffff") ] | length) as $partitions
	| def key($on; $yes; $no):
		{configured: (if $on then true else null end), source: "ufm", detail: (if $on then $yes else $no end)};
	$out + {
		success: true,
		partitions_with_pkey: $partitions,
		keys: ({
			p_key: key($partitions > 0; "\($partitions) partitions besides the default in the saved UFM data";
				"no partition besides the default"),
			management_key: key($smconf[0].m_key == "set"; "UFM reported m_key as set when the data was saved";
				"the saved UFM data does not say that m_key is set")
		} + ([ "aggregation_management_key", "vendor_specific_key", "congestion_control_key",
				"node2node_key", "manager2node_key" ]
			| map({key: ., value: {configured: null, source: "gpuwarden", detail: "GPUWarden does not read this key"}})
			| from_entries))
	}
end
# The step exit code, taken off again below.
| . + {exit: (if ($hits | length) > 0 then 1 elif $complete then 0 else 3 end)}
' "$tmp/report.json" >"$tmp/step.json" || die "the report could not be read"

code=$(jq -r '.exit' "$tmp/step.json") || die "the result could not be read"
case $code in
0 | 1 | 3) ;;
*) die "the result could not be read" ;;
esac
jq 'del(.exit)' "$tmp/step.json" >"$tmp/out.json" || die "the result could not be written"
cat "$tmp/out.json" || exit 2
exit "$code"

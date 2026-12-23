#!/usr/bin/env bash
# Writes one sacct export per UTC day for "gpuwarden correlate".
#
# Each file states its period, when it was saved and how sacct was run, and
# ends with a count and a sum of its rows, so correlate needs no --sacct-span
# and refuses a file that was cut, joined or edited. A file is written under a
# temporary name and renamed when it is complete. An existing file is never
# written again or appended to.
#
# The last DAYS complete days are looked at and the missing ones exported, so a
# run that did not happen is made up by the next one.
#
# Exit codes: 0 all files are there, 2 usage or a missing tool, 3 sacct or
# sacctmgr failed, 4 a file could not be written, 5 this user may not see the
# jobs of all users.
set -euo pipefail
umask 077

usage() {
	echo "usage: $0 -o <directory> [-n <days, default 7>]" >&2
	exit 2
}

fail() {
	local code=$1
	shift
	echo "gpuwarden-sacct-export: $*" >&2
	exit "$code"
}

outdir="" days=7
while getopts "o:n:" opt; do
	case $opt in
	o) outdir=$OPTARG ;;
	n) days=$OPTARG ;;
	*) usage ;;
	esac
done
shift $((OPTIND - 1))
[ $# -eq 0 ] && [ -n "$outdir" ] || usage
[[ $days =~ ^[1-9][0-9]{0,2}$ ]] || usage

for tool in sacct sacctmgr sha256sum awk date; do
	command -v "$tool" >/dev/null || fail 2 "$tool not found"
done
[ -d "$outdir" ] || fail 4 "$outdir is not a directory"

# Settings of the caller's shell must not change what sacct prints or asks.
export LC_ALL=C TZ=UTC
unset SLURM_TIME_FORMAT SACCT_FORMAT SACCT_FEDERATION SACCT_LOCAL SLURM_CLUSTERS

work=$(mktemp -d "$outdir/.export.XXXXXX") || fail 4 "cannot write to $outdir"
trap 'rm -rf "$work"' EXIT

# With PrivateData=jobs in slurmdbd.conf, sacct -a silently lists only the
# caller's own jobs (and those of accounts it coordinates) unless the caller is
# root, SlurmUser or an Operator or Administrator.
may_see_all_jobs() {
	local config dbd private uid slurm_uid level
	config=$(sacctmgr show configuration 2>"$work/err") ||
		fail 3 "sacctmgr show configuration failed: $(head -c 300 "$work/err")"
	# Only the part of slurmdbd counts; the lines before it are slurm.conf.
	dbd=$(awk '/^SlurmDBD configuration:/ { on = 1; next } on' <<<"$config")
	private=$(awk -F= '$1 ~ /^PrivateData[ \t]*$/ { gsub(/[ \t]/, "", $2); print $2 }' <<<"$dbd")
	[ -n "$private" ] ||
		fail 5 "sacctmgr show configuration does not give PrivateData of slurmdbd, so it cannot be told whether sacct lists the jobs of all users"
	case ",$private," in
	*,jobs,*) ;;
	*) return 0 ;;
	esac
	uid=$(id -u)
	[ "$uid" != 0 ] || return 0
	slurm_uid=$(awk -F= '$1 ~ /^SlurmUser[ \t]*$/ { print $2 }' <<<"$dbd" | sed -n 's/.*(\([0-9]*\)).*/\1/p')
	[ "$uid" != "$slurm_uid" ] || return 0
	level=$(sacctmgr -n -P show user "$(id -un)" format=AdminLevel 2>"$work/err") ||
		fail 3 "sacctmgr show user failed: $(head -c 300 "$work/err")"
	case $level in
	Operator | Admin | Administrator) return 0 ;;
	esac
	fail 5 "PrivateData=jobs is set and $(id -un) is not root, SlurmUser, Operator or Administrator: sacct would list only some jobs. Run this as root, or: sacctmgr modify user $(id -un) set adminlevel=Operator"
}

# export_day writes the file of the day that starts at the given Unix time.
export_day() {
	local from=$1 start end day file saved rows sum
	start=$(date -u -d "@$from" +%Y-%m-%dT%H:%M:%S)
	end=$(date -u -d "@$((from + 86400))" +%Y-%m-%dT%H:%M:%S)
	day=${start%T*}
	file="$outdir/sacct-$day.txt"
	[ ! -e "$file" ] || return 0

	# Through cat, so that a write that fails is seen: sacct ignores it.
	sacct -a -D -X -P --local -S "$start" -E "$end" -o "$columns" 2>"$work/err" | cat >"$work/table" ||
		fail 3 "$day: sacct or the write of its output failed: $(head -c 300 "$work/err")"
	if grep -q 'error:' "$work/err"; then
		fail 3 "$day: sacct reported an error: $(head -c 300 "$work/err")"
	fi
	[[ $(head -n 1 "$work/table") == "JobID|"* ]] || fail 3 "$day: sacct printed no header line"
	[ -z "$(tail -c 1 "$work/table")" ] || fail 3 "$day: the output of sacct is cut"
	rows=$(($(wc -l <"$work/table") - 1))

	saved=${GPUWARDEN_EXPORT_NOW:-$(date -u +%s)}
	saved=$(date -u -d "@$saved" +%Y-%m-%dT%H:%M:%SZ)
	{
		printf '#gpuwarden-sacct-export version=1 start=%sZ end=%sZ saved=%s flags=-a,-D,-X,-P,--local\n' "$start" "$end" "$saved" &&
			cat "$work/table"
	} >"$work/file" || fail 4 "$day: cannot write the export"
	sum=$(sha256sum <"$work/file") || fail 4 "$day: cannot sum the export"
	printf '#gpuwarden-sacct-end rows=%d sha256=%s\n' "$rows" "${sum%% *}" >>"$work/file" ||
		fail 4 "$day: cannot write the export"
	sync "$work/file" || fail 4 "$day: cannot write the export to disk"
	mv "$work/file" "$file" || fail 4 "$day: cannot rename the export"
}

may_see_all_jobs

# Restarts came with Slurm 25.05; sacct refuses a column it does not know.
known=$(sacct --helpformat 2>"$work/err") || fail 3 "sacct --helpformat failed: $(head -c 300 "$work/err")"
known=" $(tr -s ' \t\n' ' ' <<<"$known") "
columns=JobID,User,Account,Partition,State,Start,End,NodeList,AllocTRES
for column in Cluster Restarts; do
	[[ $known != *" $column "* ]] || columns+=,$column
done

now=${GPUWARDEN_EXPORT_NOW:-$(date -u +%s)}
[[ $now =~ ^[0-9]+$ ]] || fail 2 "GPUWARDEN_EXPORT_NOW is not a Unix time"
today=$((now - now % 86400)) # UTC midnight; UTC has no daylight saving

# The newest day first, and a day that fails does not stop the others.
status=0
for ((i = 1; i <= days; i++)); do
	(export_day $((today - i * 86400))) || status=$?
done
exit "$status"

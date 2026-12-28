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
# run that did not happen is made up by the next one. A day is exported a
# quarter of an hour after its end at the earliest, and only when sdiag shows
# nothing waiting for slurmdbd, or cannot be read.
#
# The script runs as root or an operator, so the directory and everything above
# it must belong to root or the caller and be writable by nobody else. A sticky
# directory above it, such as /tmp, is accepted: others cannot rename or remove
# what is not theirs in it. The directory itself may never be writable by
# others, sticky or not, or they could put a file where an export goes.
#
# Exit codes: 0 all files are there, 2 usage or a missing tool, 3 Slurm failed
# or is not ready, 4 a file or the directory cannot be used, 5 this user may
# not see the jobs of all users.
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

for tool in sacct sacctmgr sha256sum awk date find stat realpath ln; do
	command -v "$tool" >/dev/null || fail 2 "$tool not found in PATH=$PATH"
done
[ -d "$outdir" ] || fail 4 "$outdir is not a directory"

real=$(cd -P -- "$outdir" && pwd -P) || fail 4 "cannot enter $outdir"
[ "$(realpath -s -- "$outdir")" = "$real" ] ||
	fail 4 "$outdir goes through a symbolic link; give $real"
outdir=$real

# Whoever can write to a directory on the way can swap what is below it.
check_directories() {
	local dir=$outdir state owner mode who
	who=$(id -un)
	[ "$who" = root ] && who=root || who="root or $who"
	while :; do
		state=$(stat -c '%u %a' -- "$dir") || fail 4 "cannot look at $dir"
		read -r owner mode <<<"$state"
		[ "$owner" = 0 ] || [ "$owner" = "$EUID" ] ||
			fail 4 "$dir belongs to another user; use a directory whose whole path belongs to $who"
		if ((8#$mode & 8#022)) && { [ "$dir" = "$outdir" ] || ! ((8#$mode & 8#1000)); }; then
			fail 4 "$dir can be written to by group or others (mode $mode); chmod go-w it, or use another directory"
		fi
		[ "$dir" != / ] || return 0
		dir=$(dirname -- "$dir")
	done
}
check_directories

# Settings of the caller's shell must not change what sacct prints or asks.
export LC_ALL=C TZ=UTC
unset SLURM_TIME_FORMAT SACCT_FORMAT SACCT_FEDERATION SACCT_LOCAL SLURM_CLUSTERS

# What a killed run left behind. A day old, so that no run is using it. Only the
# name this script gives its own work directories is removed. Versions up to
# 0.5.0 used .export.XXXXXX, which others may use too: those are only named.
find "$outdir" -maxdepth 1 -type d -name '.gpuwarden-export.??????' -user "$EUID" -mtime +0 -exec rm -rf -- {} + ||
	fail 4 "cannot remove old work directories in $outdir"
find "$outdir" -maxdepth 1 -type d -name '.export.??????' -user "$EUID" -mtime +0 \
	-exec printf 'gpuwarden-sacct-export: left %s. If an older run of this script made it: rm -rf it\n' {} \; >&2 || true
work=$(mktemp -d "$outdir/.gpuwarden-export.XXXXXX") || fail 4 "cannot write to $outdir"
trap 'rm -rf "$work"' EXIT

# With PrivateData=jobs in slurmdbd.conf, sacct -a silently lists only the
# caller's own jobs (and those of accounts it coordinates) unless the caller is
# root, SlurmUser or an Operator or Administrator.
may_see_all_jobs() {
	local private uid slurm_uid level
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
	# Also with exit 0, when slurmdbd does not answer.
	if grep -q 'error:' "$work/err"; then
		fail 3 "sacctmgr show user reported an error: $(head -c 300 "$work/err")"
	fi
	case $level in
	Operator | Admin | Administrator) return 0 ;;
	esac
	fail 5 "PrivateData=jobs is set and $(id -un) is not root, SlurmUser, Operator or Administrator: sacct would list only some jobs. Run this as root, or: sacctmgr modify user $(id -un) set adminlevel=Operator"
}

# purge_cutoff sets cutoff: a day that starts before it may have lost jobs to
# PurgeJobAfter. slurmdbd purges by the end of a job, at the start of a month,
# day or hour of its own local time, which is at most 14 hours ahead of UTC.
purge_cutoff() {
	local far=$((now + 14 * 3600)) month
	purge=$(awk -F= '$1 ~ /^PurgeJobAfter[ \t]*$/ { sub(/^[ \t]+/, "", $2); sub(/[ \t]+$/, "", $2); print $2 }' <<<"$dbd")
	if [ "$purge" = NONE ]; then
		cutoff=0
	elif [[ $purge =~ ^([0-9]{1,5})\ (months|days|hours)\*?$ ]]; then
		case ${BASH_REMATCH[2]} in
		months)
			month=$(date -u -d "@$far" +%Y-%m-01) || fail 3 "cannot work out the month"
			cutoff=$(date -u -d "$month ${BASH_REMATCH[1]} months ago" +%s) ||
				fail 3 "cannot work out what PurgeJobAfter=$purge has removed"
			;;
		days) cutoff=$((far - far % 86400 - 10#${BASH_REMATCH[1]} * 86400)) ;;
		hours) cutoff=$((far - far % 3600 - 10#${BASH_REMATCH[1]} * 3600)) ;;
		esac
	else
		fail 3 "sacctmgr show configuration does not give a PurgeJobAfter of slurmdbd that can be read, so it cannot be told which days are complete"
	fi
}

# queue_state sets queue: what slurmctld has not sent to slurmdbd yet is not in
# sacct. It waits a few minutes for the queue to drain.
queue_state() {
	local out size try
	queue=unknown
	for ((try = 0; ; try++)); do
		out=$(sdiag 2>/dev/null) || return 0
		size=$(awk -F: '$1 == "DBD Agent queue size" { gsub(/[ \t]/, "", $2); print $2 }' <<<"$out")
		[[ $size =~ ^[0-9]+$ ]] || return 0
		if [[ $size =~ ^0+$ ]]; then
			queue=empty
			return 0
		fi
		[ "$try" -lt 5 ] ||
			fail 3 "slurmctld has $size messages that slurmdbd does not have yet (DBD Agent queue size in sdiag); not exporting until the queue is empty"
		sleep 60
	done
}

# export_day writes the file of the day that starts at the given Unix time.
export_day() {
	local from=$1 start end day file saved rows sum
	start=$(date -u -d "@$from" +%Y-%m-%dT%H:%M:%S)
	end=$(date -u -d "@$((from + 86400))" +%Y-%m-%dT%H:%M:%S)
	day=${start%T*}
	file="$outdir/sacct-$day.txt"
	if [ -e "$file" ] || [ -L "$file" ]; then
		[ -f "$file" ] && [ ! -L "$file" ] && [ -O "$file" ] ||
			fail 4 "$file is there and is not a regular file of this user; nothing was written for $day"
		return 0
	fi
	if ((from < cutoff)); then
		local gone="$day: not written: PurgeJobAfter is $purge in slurmdbd.conf, so jobs of that day may be gone from the database"
		# When even the newest day is gone, no export can ever be complete.
		((from != newest)) || fail 3 "$gone"
		echo "gpuwarden-sacct-export: $gone" >&2
		return 0
	fi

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
		printf '#gpuwarden-sacct-export version=1 start=%sZ end=%sZ saved=%s flags=-a,-D,-X,-P,--local queue=%s\n' "$start" "$end" "$saved" "$queue" &&
			cat "$work/table"
	} >"$work/file" || fail 4 "$day: cannot write the export"
	sum=$(sha256sum <"$work/file") || fail 4 "$day: cannot sum the export"
	printf '#gpuwarden-sacct-end rows=%d sha256=%s\n' "$rows" "${sum%% *}" >>"$work/file" ||
		fail 4 "$day: cannot write the export"
	sync "$work/file" || fail 4 "$day: cannot write the export to disk"
	# A link, not a rename: it fails when the name is taken, so of two runs at
	# once the first one keeps its file.
	if ! ln -T -- "$work/file" "$file" 2>"$work/err"; then
		[ -f "$file" ] && [ ! -L "$file" ] && [ -O "$file" ] ||
			fail 4 "$day: cannot link the export to its name: $(head -c 300 "$work/err")"
	fi
	rm -f -- "$work/file"
}

config=$(sacctmgr show configuration 2>"$work/err") ||
	fail 3 "sacctmgr show configuration failed: $(head -c 300 "$work/err")"
# Only the part of slurmdbd counts; the lines before it are slurm.conf.
dbd=$(awk '/^SlurmDBD configuration:/ { on = 1; next } on' <<<"$config")
# When slurmdbd does not answer, sacctmgr exits 0, prints why on stderr and
# leaves its part out.
[ -n "$dbd" ] ||
	fail 3 "cannot reach slurmdbd: sacctmgr show configuration printed nothing of it: $(head -c 300 "$work/err")"
may_see_all_jobs

# Restarts came with Slurm 25.05; sacct refuses a column it does not know.
known=$(sacct --helpformat 2>"$work/err") || fail 3 "sacct --helpformat failed: $(head -c 300 "$work/err")"
known=" $(tr -s ' \t\n' ' ' <<<"$known") "
columns=JobID,User,Account,Partition,State,Start,End,NodeList,AllocTRES
for column in Cluster Restarts; do
	[[ $known != *" $column "* ]] || columns+=,$column
done

clock=$(date -u +%s)
now=${GPUWARDEN_EXPORT_NOW:-$clock}
if ! [[ $now =~ ^[0-9]+$ ]] || ((now > clock)); then
	fail 2 "GPUWARDEN_EXPORT_NOW is not a Unix time in the past"
fi
purge_cutoff

# The days that are over for a quarter of an hour, newest first. UTC has no
# daylight saving.
today=$((now - now % 86400))
wanted=()
missing=no
for ((i = 1; i <= days; i++)); do
	from=$((today - i * 86400))
	((from + 86400 + 900 <= now)) || continue
	wanted+=("$from")
	day=$(date -u -d "@$from" +%Y-%m-%d)
	[ -e "$outdir/sacct-$day.txt" ] || ((from < cutoff)) || missing=yes
done
newest=${wanted[0]-}
queue=unknown
[ "$missing" = no ] || queue_state

# A day that fails does not stop the others.
status=0
for from in ${wanted[@]+"${wanted[@]}"}; do
	(export_day "$from") || status=$?
done
exit "$status"

#!/usr/bin/env bash
# Apptainer and Enroot on a throwaway Ubuntu 24.04 VM (no GPU, no Slurm).
# For Enroot and Apptainer each: an unsafe setting with a visible effect, the
# safe setting without it, and a GPUWarden scan of both config files.
#
#   sudo GPUWARDEN_BIN=/path/to/gpuwarden lab/gpu/hpc-containers.sh
#
# It makes two test users, changes /etc/enroot and /etc/apptainer, and undoes
# both at the end. The packages stay installed. Do not run it on a machine that
# already has these tools in use.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
. "$HERE/lib.sh"

A=gwtenanta
B=gwtenantb
WORK=/srv/gpuwarden-hpc
MARK="$LAB_HOME/hpc-containers"

[ "$(id -u)" = 0 ] || die "run as root"
# shellcheck disable=SC1091
. /etc/os-release
[ "$ID $VERSION_ID" = "ubuntu 24.04" ] && [ "$(dpkg --print-architecture)" = amd64 ] || die "needs Ubuntu 24.04 on amd64"
[ -x "${GPUWARDEN_BIN:-}" ] || die "set GPUWARDEN_BIN to a gpuwarden binary for linux/amd64"
if [ ! -e "$MARK" ] && { [ -e /etc/enroot ] || [ -e /etc/apptainer ]; }; then
  die "Enroot or Apptainer is already installed here: use a fresh VM"
fi
for u in "$A" "$B"; do
  ! id "$u" >/dev/null 2>&1 || die "user $u exists already"
done
[ ! -e "$WORK" ] || die "$WORK exists already"
mkdir -p "$LAB_HOME"
: >"$MARK"

MADE_USERS=()
cleanup() {
  local u
  for u in ${MADE_USERS[@]+"${MADE_USERS[@]}"}; do userdel -r "$u" >/dev/null 2>&1 || echo "delete user $u by hand: userdel -r $u" >&2; done
  rm -rf "$WORK"
  for f in /etc/enroot/enroot.conf /etc/apptainer/apptainer.conf; do
    if [ -f "$f.gpuwarden" ]; then mv -f "$f.gpuwarden" "$f"; fi
  done
}
trap cleanup EXIT

log "== install"
apt-get update -q
apt-get install -y -q curl ca-certificates
fetch "$ENROOT_URL" "$ENROOT_SHA" "$DL/enroot_$ENROOT_VERSION.deb"
fetch "$APPTAINER_BASE/apptainer_${APPTAINER_VERSION}_amd64.deb" "$APPTAINER_SHA" "$DL/apptainer_$APPTAINER_VERSION.deb"
fetch "$APPTAINER_BASE/apptainer-suid_${APPTAINER_VERSION}_amd64.deb" "$APPTAINER_SUID_SHA" "$DL/apptainer-suid_$APPTAINER_VERSION.deb"
apt-get install -y -q "$DL/enroot_$ENROOT_VERSION.deb" "$DL/apptainer_$APPTAINER_VERSION.deb" \
  "$DL/apptainer-suid_$APPTAINER_VERSION.deb" squashfs-tools e2fsprogs fuse2fs busybox-static cryptsetup-bin python3
cp /etc/enroot/enroot.conf /etc/enroot/enroot.conf.gpuwarden
cp /etc/apptainer/apptainer.conf /etc/apptainer/apptainer.conf.gpuwarden

useradd -m "$A"
MADE_USERS+=("$A")
useradd -m "$B"
MADE_USERS+=("$B")
mkdir -p "$WORK"
chmod 755 "$WORK"

as_user() { # USER CMD...
  local u="$1"; shift
  (cd / && runuser -u "$u" -- env -i HOME="/home/$u" USER="$u" PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin "$@")
}

enroot_conf() { # DATA_PATH_LINE
  cp /etc/enroot/enroot.conf.gpuwarden /etc/enroot/enroot.conf
  # The runtime path is under /run by default, which these users cannot create
  # without a login session.
  printf '\nENROOT_RUNTIME_PATH %s/runtime/user-$(id -u)\n%s\n' "$WORK" "$1" >>/etc/enroot/enroot.conf
}

# scan NAME: scan the two config files as they are now.
scan() {
  local d="$WORK/scan-$1"
  mkdir -p "$d"
  cp /etc/enroot/enroot.conf /etc/apptainer/apptainer.conf "$d/"
  if [ -d /etc/enroot/enroot.conf.d ]; then cp -R /etc/enroot/enroot.conf.d "$d/"; fi
  log "-- scan: $1"
  # The scontrol files are not here, so the scan is incomplete by design.
  "$GPUWARDEN_BIN" scan --slurm-dir "$d" --json "$d.json" >"$d.txt" 2>&1 || true
  [ -s "$d.json" ] || { cat "$d.txt"; die "the scan wrote no report"; }
  python3 -I -c 'import json, sys
for f in json.load(open(sys.argv[1]))["findings"]:
    print(f["ruleId"], f["message"])' "$d.json"
}
found() { # NAME RULE
  python3 -I -c 'import json, sys
sys.exit(0 if any(f["ruleId"] == sys.argv[2] for f in json.load(open(sys.argv[1]))["findings"]) else 1)' "$WORK/scan-$1.json" "$2"
}

mkdir -p "$WORK/runtime" "$WORK/shared" "$WORK/per-user"
chmod 1777 "$WORK/runtime" "$WORK/shared"
chmod 755 "$WORK/per-user"
for u in "$A" "$B"; do install -d -m 0700 -o "$u" -g "$u" "$WORK/per-user/user-$(id -u "$u")"; done

log "== Enroot: an image with a file of tenant A"
install -d -o "$A" -g "$A" "/home/$A/image" "/home/$A/image/etc"
as_user "$A" sh -c "echo secret-of-tenant-a >/home/$A/image/etc/secret"
chmod 755 "/home/$A/image" "/home/$A/image/etc"
chmod 644 "/home/$A/image/etc/secret"
as_user "$A" mksquashfs "/home/$A/image" "/home/$A/image.sqsh" -noappend -quiet -no-progress

log "== Enroot: one data path for every user"
enroot_conf "ENROOT_DATA_PATH $WORK/shared"
as_user "$A" enroot create --name job "/home/$A/image.sqsh"
# The image itself is in A's home directory, which B cannot enter.
! as_user "$B" cat "/home/$A/image/etc/secret" >/dev/null 2>&1 || die "B can read A's home directory, so this VM shows nothing"
got="$(as_user "$B" cat "$WORK/shared/job/etc/secret" || true)"
[ "$got" = secret-of-tenant-a ] || die "expected B to read A's unpacked container, got: $got"
log "LEAK: tenant B reads the file in tenant A's container"
scan unsafe-enroot
found unsafe-enroot GPW-117 || die "GPW-117 did not fire"

log "== Enroot: the user in the data path"
enroot_conf "ENROOT_DATA_PATH $WORK/per-user/user-\$(id -u)"
as_user "$A" enroot create --name job "/home/$A/image.sqsh"
path="$WORK/per-user/user-$(id -u "$A")/job/etc/secret"
[ "$(as_user "$A" cat "$path")" = secret-of-tenant-a ] || die "A cannot read its own container, so the refusal would mean nothing"
! as_user "$B" cat "$path" >/dev/null 2>&1 || die "B reads A's container with the user in the path"
log "no leak: tenant B is refused"
scan safe
! found safe GPW-117 || die "GPW-117 fired with the user in the path"
! found safe GPW-115 || die "GPW-115 fired on the packaged apptainer.conf"

log "== Apptainer: which driver mounts an ext3 image that a user wrote"
box="/home/$A/box"
install -d -o "$A" -g "$A" "$box" "$box/bin" "$box/data" "$box/dev" "$box/etc" "$box/proc" "$box/sys" "$box/tmp" "/home/$A/ext"
install -m 755 /bin/busybox "$box/bin/busybox"
as_user "$A" sh -c "echo mine >/home/$A/ext/file"
as_user "$A" truncate -s 8M "/home/$A/user.ext3"
as_user "$A" mkfs.ext3 -q -F -d "/home/$A/ext" "/home/$A/user.ext3"

# The file system type of /data inside the container, or the tool's error.
data_mount() {
  as_user "$A" apptainer exec --bind "/home/$A/user.ext3:/data:image-src=/" "$box" \
    /bin/busybox awk '$2 == "/data" { print "type=" $3 }' /proc/mounts 2>&1 || true
}

echo "allow setuid-mount extfs = yes" >>/etc/apptainer/apptainer.conf
out="$(data_mount)"
printf '%s\n' "$out"
printf '%s' "$out" | grep -E '^type=ext[234]$' >/dev/null || die "expected a kernel ext mount with allow setuid-mount extfs = yes"
log "EXPOSED: the kernel driver mounted the user's image"
scan unsafe-apptainer
found unsafe-apptainer GPW-115 || die "GPW-115 did not fire"

cp /etc/apptainer/apptainer.conf.gpuwarden /etc/apptainer/apptainer.conf
out="$(data_mount)"
printf '%s\n' "$out"
if printf '%s' "$out" | grep -E '^type=fuse' >/dev/null; then
  log "not exposed: the image is mounted through FUSE"
elif printf '%s' "$out" | grep 'disallows users from mounting extfs' >/dev/null; then
  log "not exposed: Apptainer refuses the kernel mount"
else
  die "with the packaged config the run shows neither a FUSE mount nor the refusal"
fi

log "== Apptainer: an encrypted SIF with allow setuid-mount squashfs = no"
pass=not-a-real-secret
sif="/home/$A/encrypted.sif"
# Root builds it with the packaged config, which gives the device-mapper format.
# This stands for a user who builds the image on a machine of their own.
APPTAINER_ENCRYPTION_PASSPHRASE="$pass" apptainer build --encrypt "$sif" "$box"
chown "$A:$A" "$sif"
apptainer sif list "$sif"
apptainer sif list "$sif" | grep -i 'encrypted squashfs' >/dev/null || die "the image is not in the device-mapper format, so this shows nothing"

# encrypted_conf LINE...: the packaged config with kernel squashfs mounts off.
# Without the overlay the mounted image shows as the root of the container.
encrypted_conf() {
  local conf=/etc/apptainer/apptainer.conf
  cp "$conf.gpuwarden" "$conf"
  sed -i 's/^enable overlay *=.*/enable overlay = no/' "$conf"
  printf '\n%s\n' "allow setuid-mount squashfs = no" "$@" >>"$conf"
}
# The mounts of the container, or the tool's error.
sif_mounts() {
  as_user "$A" env APPTAINER_ENCRYPTION_PASSPHRASE="$pass" apptainer exec "$sif" \
    /bin/busybox awk '{ print "type=" $3 " at=" $2 " from=" $1 }' /proc/mounts 2>&1 || true
}
shown() { printf '%s\n' "$1" | grep -E 'squashfs|fuse|at=/ |at=/bin |ERROR|FATAL' || printf '%s\n' "$1"; }

encrypted_conf
out="$(sif_mounts)"
shown "$out"
printf '%s\n' "$out" | grep '^type=squashfs ' >/dev/null || die "expected a kernel squashfs mount with allow setuid-mount encrypted unset"
log "EXPOSED: the kernel squashfs driver mounted the user's encrypted image"
scan unsafe-encrypted
found unsafe-encrypted GPW-116 || die "GPW-116 did not fire"

encrypted_conf "allow setuid-mount encrypted = no"
out="$(sif_mounts)"
shown "$out"
! printf '%s\n' "$out" | grep '^type=squashfs ' >/dev/null || die "a kernel squashfs mount with allow setuid-mount encrypted = no"
printf '%s\n' "$out" | grep 'disallows users from mounting device-mapper encrypted' >/dev/null || die "expected Apptainer to refuse the image"
log "not exposed: Apptainer refuses the encrypted image"
scan safe-encrypted
! found safe-encrypted GPW-116 || die "GPW-116 fired with allow setuid-mount encrypted = no"

log "PASS"

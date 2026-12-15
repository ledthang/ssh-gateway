#!/usr/bin/env bash
# Hosted Linux CI only: use a new, bounded loop filesystem, never a live volume.
set -euo pipefail
root="$(mktemp -d)"
mountdir="$root/volume"
mkdir "$mountdir" "$root/archive"
cleanup() {
  if mountpoint -q "$mountdir"; then
    sudo umount "$mountdir" || { echo 'Disposable fixture unmount failed' >&2; return 1; }
  fi
  rm -rf -- "$root"
}
trap cleanup EXIT
truncate -s 768M "$root/fixture.ext4"
mkfs.ext4 -q -F -m 0 "$root/fixture.ext4"
sudo mount -o loop,nodev,nosuid,noexec "$root/fixture.ext4" "$mountdir"
mountpoint -q "$mountdir"
sudo chown "$(id -u):$(id -g)" "$mountdir"
chmod 700 "$mountdir" "$root/archive"
node scripts/rehearse-storage.js "$mountdir" "$root/archive"

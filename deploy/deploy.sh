#!/bin/sh
# Install the backend artifact from a successful release run; never build or restore state.
set -eu
host=$1 domain=$2 repo=$3 run=$4 tag=$5 sha=$6
case "$domain" in ''|*[!a-zA-Z0-9.-]*) echo 'invalid domain' >&2; exit 1;; esac
cd "$(dirname "$0")/.."
python3 deploy/release-run.py "$repo" "$run" "$tag" "$sha"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
gh run download "$run" --repo "$repo" --name archive-x86_64-unknown-linux-musl --dir "$tmp"
tar -xzf "$tmp"/letmeknow-*-x86_64-unknown-linux-musl.tar.gz --strip-components=1 -C "$tmp"
python3 - "$tmp/backend.json" "$domain" <<'PY'
import json, sys
if json.load(open(sys.argv[1]))["domain"] != sys.argv[2]:
    sys.exit("selected artifact targets a different backend domain")
PY
ssh "$host" 'set -eu
  id letmeknow >/dev/null
  test -s /var/lib/letmeknow/membership.ready
'
attempt=$(python3 -c 'import secrets; print(secrets.token_hex(8))')
scp -q "$tmp/letmeknow" "$host:/usr/local/bin/letmeknow.new"
sed "s|@DOMAIN@|$domain|" "$tmp/letmeknow.service" > "$tmp/service"
scp -q "$tmp/service" "$host:/etc/systemd/system/letmeknow.service.new"

cleanup_attempt() {
  ssh "$host" "attempt='$attempt'"'
    set -eu
    bin=/usr/local/bin/letmeknow
    unit=/etc/systemd/system/letmeknow.service
    rm -f "${bin}.new" "${unit}.new" "${bin}.prev.${attempt}" "${unit}.prev.${attempt}"
  ' || true
}

rollback() {
  echo "deploy verification failed; restoring any replaced targets from attempt $attempt" >&2
  ssh "$host" "attempt='$attempt'"'
    set -eu
    bin=/usr/local/bin/letmeknow
    unit=/etc/systemd/system/letmeknow.service
    bin_bk="${bin}.prev.${attempt}"
    unit_bk="${unit}.prev.${attempt}"
    restored=0
    if [ -f "$bin_bk" ]; then
      mv -f "$bin_bk" "$bin"
      restored=1
    fi
    if [ -f "$unit_bk" ]; then
      mv -f "$unit_bk" "$unit"
      restored=1
    fi
    rm -f "${bin}.new" "${unit}.new"
    if [ "$restored" -eq 1 ]; then
      systemctl daemon-reload
      systemctl restart letmeknow
    fi
  ' || true
}

if ! ssh "$host" "attempt='$attempt'"'
  set -eu
  bin=/usr/local/bin/letmeknow
  unit=/etc/systemd/system/letmeknow.service
  swap() {
    if [ -f "$2" ]; then
      ln "$2" "$3"
    fi
    if ! mv -f "$1" "$2"; then
      rm -f "$3"
      return 1
    fi
  }
  chmod 755 "${bin}.new"
  chmod 644 "${unit}.new"
  swap "${bin}.new" "$bin" "${bin}.prev.${attempt}"
  swap "${unit}.new" "$unit" "${unit}.prev.${attempt}"
  systemctl daemon-reload
  systemctl enable letmeknow
  systemctl restart letmeknow
  systemctl is-active --quiet letmeknow
'; then
  rollback
  exit 1
fi

if ! python3 deploy/check-backend.py "$tmp/backend.json" "$tag"; then
  rollback
  exit 1
fi

cleanup_attempt

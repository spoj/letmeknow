# Deploying letmeknow

- `https://letmeknow.dev`: a static page, `site/`, served by GitHub Pages, which invite links open: it shows the commands that join with them.
- `https://relay.letmeknow.dev`: `letmeknow serve`, the dual-plane HTTPS membership authority (Plane 1: `/membership/6/*`, `/.well-known/letmeknow.json`) and blind store-and-forward carrier (Plane 2: `/sf/1/{put,pull,watch}`), on the VPS (129.212.227.207, 2400:6180:0:d2:0:3:37cd:7000; Ubuntu with a `letmeknow` user, a swap file and unattended security updates). It runs 100% over HTTPS (HTTP/2 + HTTP/1.1): it needs only TCP 22, 80 (HTTP -> 301 HTTPS redirect) and 443 open — no UDP port, no WebSockets, and no `iroh-relay`. It gets its own TLS certificate via Let's Encrypt TLS-ALPN-01 and serves no pages: it answers `/health` (`version`, `membership`, `roles`), `/ping`, `/.well-known/letmeknow.json` (`key`, `carriers`), `/membership/6/*`, and `/sf/1/*`.

Its domain, directory (`key` and advertised `carriers`), and public key are in `deploy/backend.json`; `crates/proto/src/links.rs` holds its built-in domain and key (`Directory::builtin()`). Its private signing key exists only in the VPS's state directory, `/var/lib/letmeknow`.

## Backups and state files

- **Back up only Plane 1 state:** `membership.db` (online consistent snapshot via `sqlite3 /var/lib/letmeknow/membership.db ".backup ..."`), offline encrypted `membership.key`, and `membership.ready`.
- **Exclude `carrier.db*`:** Plane 2 (`carrier.db`, `carrier.db-wal`, `carrier.db-shm`) is a 100% disposable, untrusted ciphertext cache with uniform TTL and fair-share-prioritized eviction. Clients hold custody of messages until peer `Summary` confirmation and repair post-wipe gaps via `Want`.

## A release

`deploy/release.sh X.Y.Z <notes file>` publishes the release, and a release that failed after its tag is run again; it then prints two commands. The backend's takes the release run's artifacts and checks them against its tag and commit, and rebuilds nothing. A new minor (`X.Y.0`) also moves the `@letmeknow/cli@` pins in `README.md`, `SKILL.md`, `site/index.html` and `AGENTS.md` to it, in the release commit, and prints the `pi-letmeknow` `MINOR` and the `claude-letmeknow` pin to set by hand.

1. Backend: `deploy/deploy.sh root@129.212.227.207 relay.letmeknow.dev spoj/letmeknow <run> vX.Y.Z <sha>` installs the Linux binary and systemd unit while the service runs, then enables and restarts it, and checks that `/health` reports the version, key, and roles, that `/.well-known/letmeknow.json` matches `deploy/backend.json`, and that every advertised carrier answers `400` to `POST /sf/1/watch` with `{}`. A first start may still be getting its certificate: rerun the check with `deploy/check-backend.py deploy/backend.json vX.Y.Z`.
2. Site: `gh workflow run pages.yml --repo spoj/letmeknow -f release_tag=vX.Y.Z` publishes the tag's `site/`; approve its `github-pages` deployment.

## A new minor

Its sessions share no group with the previous minor's: links, groups and homes (`letmeknow-v16`) are each minor's own, while `<data_local_dir>/letmeknow/device.json` is shared across minors so device fingerprints stay unchanged. A minor that keeps the membership routes (`/membership/6/`) keeps `membership.db` (`FORMAT = 8`) and `membership.key`.

### Hard `0.26 -> 0.27` cutover (M0–M2) and emergency rollback

`0.27.0` (`PROTOCOL = 16`, `#16.` invites) removes `iroh`, `iroh-relay`, `/relay`, and UDP 7842 cleanly without a `0.26` coexistence bridge. `membership.db` (`FORMAT = 8`) and `membership.key` remain untouched on disk.

- **M0 (Pre-flight backup & gates):**
  ```sh
  ssh root@129.212.227.207 'set -eu; umask 077; bk="/root/lmk-backup-0.26.7-$(date -u +%Y%m%dT%H%M%SZ)"; mkdir -p "$bk"; sqlite3 /var/lib/letmeknow/membership.db ".backup '\''$bk/membership.db'\''"; cp -p /var/lib/letmeknow/membership.{key,ready} /etc/systemd/system/letmeknow.service "$bk/"; cp -p /usr/local/bin/letmeknow "$bk/letmeknow-0.26.7"; sha256sum "$bk"/* > "$bk/SHA256SUMS"; ls -lh /var/lib/letmeknow/membership.db*; df -h /var/lib/letmeknow'
  ```
  Copy `$bk/membership.key` offline to encrypted personal storage. Verify `membership.db` is under `1.5 GiB` before using `--disk 2048` (if larger, keep `--disk 3072 --sf-disk 1536`) and `>= 4.5 GiB` free on `/var/lib/letmeknow`.
- **M1 (Server cutover, `<= 2 s` restart):**
  1. Run `deploy/release.sh 0.27.0 notes-0.27.0.md`.
  2. Deploy: `deploy/deploy.sh root@129.212.227.207 relay.letmeknow.dev spoj/letmeknow <run> v0.27.0 <sha>`.
  3. Close legacy UDP port: `ssh root@129.212.227.207 'ufw delete allow 7842/udp && ! ss -ulnp | grep -q 7842'`.
  4. Verify: `deploy/check-backend.py deploy/backend.json v0.27.0` and `curl --http2 -fsS https://relay.letmeknow.dev/health`.
- **M2 (Clients & fresh `#16.` groups):**
  1. Publish `site/` (`gh workflow run pages.yml --repo spoj/letmeknow -f release_tag=v0.27.0`) and bump external pins (`pi-letmeknow`, `claude-letmeknow`, `hc-letmeknow`).
  2. Start fresh `0.27` sessions (`letmeknow-v16/`, sharing `device.json`) and create fresh `#16.` groups.
- **Emergency rollback (server):**
  Re-open UDP 7842 (`ssh root@129.212.227.207 'ufw allow 7842/udp'`) and redeploy `v0.26.7` via `deploy/deploy.sh` (or restore `/root/lmk-backup-0.26.7-*/{letmeknow-0.26.7,letmeknow.service}` and `systemctl daemon-reload && systemctl restart letmeknow`). `membership.db` stays `FORMAT = 8`, `membership.key` is untouched, and `0.26.7` ignores `carrier.db*`. `deploy/check-backend.py` handles `v0.26.7`'s `backend.json` (no `carriers` field) safely.

## A new service

A new service's state is made before its release, which names its key, by a binary built from `main` (`cargo build --release --target x86_64-unknown-linux-musl -p letmeknow`) and copied to the VPS. There, as root, into a directory that does not exist yet:

    ./letmeknow serve --initialize --domain relay.letmeknow.dev --state /var/lib/letmeknow.new
    chown -R letmeknow: /var/lib/letmeknow.new

It prints the new domain and public key: put the key in `deploy/backend.json`'s `directory` and in `crates/proto/src/links.rs`, and release. The directory is what the service publishes at `/.well-known/letmeknow.json` once it runs. A new key is a new service: groups of the old one do not move to it.

## Split-host migration (zero-partition, 3-phase)

Plane 1 (membership) and Plane 2 (carrier) run in the same binary by default (`--membership=true --carrier=true`) with separate SQLite files, worker semaphores, and in-flight/rate budgets. To move Plane 2 onto a separate host without partitioning clients or bumping the protocol:

1. **Boot Host B (carrier-only):**
   `letmeknow serve --domain sf1.letmeknow.dev --state /var/lib/letmeknow-sf1 --membership=false --carrier=true --sf-disk 65536` (or `--sf-ram-only`).
2. **Phase 1 (24 h dual-advertised drain):**
   Update Host A with `--carrier=true --advertise-carrier https://sf1.letmeknow.dev --advertise-carrier https://relay.letmeknow.dev` and matching `deploy/backend.json`. Refreshed clients write to both URLs and read both; unrefreshed clients (`FRESH = 10 min`) still see every message on `relay`.
3. **Phase 2 (24 h single-advertised drain):**
   Drop `https://relay.letmeknow.dev` from `--advertise-carrier` while keeping `--carrier=true` on Host A so stragglers finish pulling.
4. **Phase 3 (cutover):**
   Flip Host A to `--carrier=false` and remove `/var/lib/letmeknow/carrier.db*`.

## Optional reverse proxy and zero-leak monitoring

- **Reverse proxy (self-hosters):** Disable access logs (`access_log off` in nginx; omit `log` in Caddy). Set `client_max_body_size 20m` (Caddy `max_size 20MB`), `proxy_buffering off`, `proxy_request_buffering off`, and `proxy_read_timeout 180s` (Caddy `response_header_timeout 45s` > `25 s` `/sf/1/watch` hold). Cloudflare Proxy works natively on `/sf/1/*`.
- **Zero-leak monitoring:**
  ```sh
  curl -fsS https://relay.letmeknow.dev/health | jq .
  curl -fsS https://relay.letmeknow.dev/.well-known/letmeknow.json | jq .
  df -h /var/lib/letmeknow && ls -lh /var/lib/letmeknow/{membership,carrier}.db*
  sqlite3 -readonly /var/lib/letmeknow/carrier.db \
    "SELECT 'tags', count(*) FROM tag_meta UNION ALL SELECT 'items', count(*) FROM items UNION ALL SELECT 'payload_mib', coalesce(sum(total_bytes),0)/1048576 FROM tag_meta UNION ALL SELECT 'used_mib', ((SELECT page_count FROM pragma_page_count)-(SELECT freelist_count FROM pragma_freelist_count))*(SELECT page_size FROM pragma_page_size)/1048576;"
  ```

## Limits

The protocol's limits (entry and page sizes, the 30 days a log let go is remembered, the 28 days a session waits before taking a log with nothing new as let go, the unified `16 MiB` message cap) are fixed. The service's own limits are set by `serve` flags sized to its machine:

| Flag | Default | Limits |
| --- | --- | --- |
| `--membership[=BOOL]` | `true` | enable Plane 1 membership authority (`/membership/6/*`, `/.well-known/letmeknow.json`) |
| `--carrier[=BOOL]` | `true` | enable Plane 2 blind store-and-forward carrier (`/sf/1/*`) |
| `--advertise-carrier <URL>` | `https://<domain>` (if `--carrier=true`) | 1–4 canonical `https://` carrier base URLs published in `/.well-known/letmeknow.json` |
| `--carrier-state <PATH>` | `--state` | directory holding `carrier.db` |
| `--disk <MiB>` | 4096 | `membership.db` pages and WAL; appends past it are refused as quota |
| `--retention <days>` | 7 | days a membership log is kept after its first entry, 7 to 25 |
| `--appends-per-minute` | 600 | membership appends of each address |
| `--append-mib-per-day` | 256 | membership bytes appended by each address |
| `--reads-per-minute` | 600 | membership reads of each address |
| `--read-mib-per-minute` | 64 | membership bytes read by each address |
| `--new-logs-per-day` | 2000 | membership logs each address starts a day |
| `--requests-at-once` | 8 | membership requests in flight from each source |
| `--mib-at-once` | 16 | membership bytes in flight from each source |
| `--mib-at-once-in-all` | 256 | membership bytes in flight over all sources |
| `--db-work` | 4 | membership requests working on `membership.db` at once |
| `--sources` | 1048576 | sources each rate limit tracks; new ones past it are refused |
| `--sf-disk <MiB>` | 16384 (512 with `--sf-ram-only`) | logical storage cap for `carrier.db` (evicts by TTL, then fair-share whales, then global FIFO) |
| `--sf-min-free <MiB>` | `max(1024, fs_total/10)` | soft OS partition free-space floor for `carrier.db` (hard floor `max(512, soft/2)` refuses `507`) |
| `--sf-ttl-hours <H>` | 168 | uniform blob retention TTL in hours (1 to 720) |
| `--sf-ram-only` | `false` | keep `carrier.db` in SQLite `:memory:` |
| `--sf-mib-at-once <MiB>` | 64 | carrier bytes in flight from each source (keep `>= 48` so one client can run 2 concurrent `16 MiB` ops) |
| `--sf-mib-at-once-in-all <MiB>` | 512 | carrier bytes in flight over all sources |
| `--sf-watches-total` | 16384 | concurrent `/sf/1/watch` long-polls over all sources |
| `--sf-put-mib-per-day <MiB>` | 2048 | carrier bytes each source may PUT per day |
| `--max-connections` | 4096 | concurrent TLS connections over all clients |
| `--max-connections-per-ip` | 64 | concurrent TLS connections per client IP or IPv6 `/64` (IPv6 `/48` gets 16x) |

Per address means an IPv4 address or an IPv6 `/64`, and a `/48` gets 16 times as much.

## Sizing

- **Personal VPS (`deploy/letmeknow.service`, 1 vCPU, 1 GB RAM, 10 GB SSD):** `--disk 2048 --mib-at-once-in-all 64 --sources 32768 --max-connections 1024 --sf-disk 2048 --sf-min-free 1024 --sf-mib-at-once 48 --sf-mib-at-once-in-all 128 --sf-watches-total 2048` (`LimitNOFILE=65536`, `MemoryHigh=700M`, `MemoryMax=850M`). Setting `--sf-mib-at-once 48` allows a single client to overlap two `16 MiB + 128 KiB` transfers (`32.25 MiB`) while keeping combined Plane 1 + Plane 2 in-flight buffers (`64 + 128 = 192 MiB`) safely inside `1 GB` RAM.
- **Team (`2 vCPU, 4 GB RAM, 50 GB NVMe`):** `--disk 16384 --sf-disk 24576`.
- **Public 100,000 active devices (`4–8 cores, 16–32 GB RAM`, `LimitNOFILE=262144`):** Each device starting 10 sessions a day in two groups and sending ~20 messages produces ~2.5 million membership appends/day (~29/s average, ~290/s peak) and ~255 reads/s average (~2,500/s peak). A week of membership entries is ~140 GB (`--disk 204800` on a 250 GB datacenter SSD with power-loss protection, ~3 ms sync latency); run `carrier.db` on a separate NVMe via `--carrier-state` or split Plane 2 onto dedicated carrier hosts. `crates/membership/tests/load.rs` benchmarks the membership store (`cargo test --release -p lmk-membership --test load -- --ignored --nocapture`).

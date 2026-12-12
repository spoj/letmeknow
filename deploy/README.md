# Deploying letmeknow

- `https://letmeknow.dev`: a static page, `site/`, served by GitHub Pages, which invite links open: it shows the commands that join with them.
- `https://relay.letmeknow.dev`: `letmeknow serve`, the dual-plane HTTPS membership authority (Plane 1: `/membership/6/*`, `/.well-known/letmeknow.json`) and blind store-and-forward carrier (Plane 2: `/sf/1/{put,pull,watch}`), on the VPS (129.212.227.207, 2400:6180:0:d2:0:3:37cd:7000; Ubuntu with a `letmeknow` user, a swap file and unattended security updates). It runs 100% over HTTPS (HTTP/2 + HTTP/1.1): it needs only TCP 22, 80 (HTTP -> 301 HTTPS redirect) and 443 open — no UDP port, no WebSockets, and no `iroh-relay`. It gets its own TLS certificate via Let's Encrypt TLS-ALPN-01 and serves no pages: it answers `/health` (`version`, `membership`, `roles`), `/ping`, `/.well-known/letmeknow.json` (`key`, `carriers`), `/membership/6/*`, and `/sf/1/*`.

Its domain, directory (`key` and advertised `carriers`), and public key are in `deploy/backend.json`; `crates/proto/src/links.rs` holds its built-in domain and key (`Directory::builtin()`). Its private signing key exists only in the VPS's state directory, `/var/lib/letmeknow`.

## Backups and state files

- **Back up both Plane 1 and Plane 2 disk state:**
  - **Plane 1 (`membership.db`):** online consistent snapshot via `sqlite3 /var/lib/letmeknow/membership.db ".backup ..."`, plus offline encrypted `membership.key`, and `membership.ready`.
  - **Plane 2 (`carrier.db`):** online consistent snapshot via `sqlite3 /var/lib/letmeknow/carrier.db ".backup ..."`. Under `0.28`'s publish-once model, disk `carrier.db` runs with `PRAGMA synchronous = FULL`, `PRAGMA fullfsync = ON`, and TTL-only expiry (7 days by default; never silently evicting unexpired rows, returning `507 Insufficient Storage` with `X-Lmk-Full: tag|source|disk` if over per-tag, per-source, global, or OS free-space budgets), holding the authoritative 7-day ciphertext window for offline members. The 32-byte HMAC secret `<carrier-state>/source.key` (mode `0600`) lives strictly outside `carrier.db` so a leaked `carrier.db` backup cannot be used to brute-force client IPs; keep `source.key` out of shared database snapshots (if omitted on restore, existing rows expire normally and new traffic starts fresh attribution).

## A release

`deploy/release.sh X.Y.Z <notes file>` publishes the release, and a release that failed after its tag is run again; it then prints two commands. The backend's takes the release run's artifacts and checks them against its tag and commit, and rebuilds nothing. A new minor (`X.Y.0`) also moves the `@letmeknow/cli@` pins in `README.md`, `SKILL.md`, `site/index.html` and `AGENTS.md` to it, in the release commit, and prints the `pi-letmeknow` `MINOR` and the `claude-letmeknow` pin to set by hand.

1. Backend: `deploy/deploy.sh root@129.212.227.207 relay.letmeknow.dev spoj/letmeknow <run> vX.Y.Z <sha>` installs the Linux binary and systemd unit while the service runs, then enables and restarts it, and checks that `/health` reports the version, key, and roles, that `/.well-known/letmeknow.json` matches `deploy/backend.json`, and that the advertised carrier answers `400` to `POST /sf/1/watch` with `{}`. A first start may still be getting its certificate: rerun the check with `deploy/check-backend.py deploy/backend.json vX.Y.Z`.
2. Site: `gh workflow run pages.yml --repo spoj/letmeknow -f release_tag=vX.Y.Z` publishes the tag's `site/`; approve its `github-pages` deployment.

## A new minor

### 0.28 to 0.29

Protocol 18 uses fresh rooms and one new device key per versioned home. Keep `letmeknow-v17` and its unversioned signing key intact. Use separate v18 homes for each isolated service. Start with `listen --device` or `listen --detached`, create new rooms from the designated admin, and enroll each other device once with a fresh link. Keep the pre-admission list empty for admin-only rooms. Allocate retained routes with `reserve` or `listen --keep` before updating harness bindings. Verify both directions, restart, resume, and check the member and admin lists. Roll back by switching clients and bindings back to their original homes. Pending work and history stay in their originating protocol.

Membership HTTP routes, carrier routes and server database formats stay unchanged. Back up both SQLite databases and service state before deploying the new binary.

### `0.27 -> 0.28` server upgrade & client migration

`0.28.0` (`PROTOCOL = 17`, `#17.` invites, `letmeknow-v17/`) is 100% wire-compatible with `0.27` on all server HTTP routes (`/membership/6/*`, `/sf/1/{put,pull,watch}`, `/.well-known/letmeknow.json`), and `site/index.html` dispatches `#16.` links to `@letmeknow/cli@0.27` and `#17.` links to `@letmeknow/cli@0.28`. Existing `0.27` (`letmeknow-v16/`) clients continue running normally against the upgraded `0.28` server **while below tag, per-source, and disk storage limits**. Because `0.28` enforces TTL-only retention and returns `507 Insufficient Storage` (instead of `0.27`'s silent FIFO trimming) when a tag (`8,192` items / `128 MiB`), per-source, or disk cap is reached — and `0.27` clients count `507` toward their URL-wide circuit breaker — migrate busy `0.27` groups onto `0.28` promptly rather than leaving high-volume `0.27` epochs near tag caps on a shared `0.28` relay.

- **Pre-flight backup:**
  ```sh
  ssh root@129.212.227.207 'set -eu; umask 077; bk="/root/lmk-backup-$(date -u +%Y%m%dT%H%M%SZ)"; mkdir -p "$bk"; sqlite3 /var/lib/letmeknow/membership.db ".backup '\''$bk/membership.db'\''"; [ ! -f /var/lib/letmeknow/carrier.db ] || sqlite3 /var/lib/letmeknow/carrier.db ".backup '\''$bk/carrier.db'\''"; cp -p /var/lib/letmeknow/membership.{key,ready} /etc/systemd/system/letmeknow.service "$bk/"; cp -p /usr/local/bin/letmeknow "$bk/letmeknow.prev"; sha256sum "$bk"/* > "$bk/SHA256SUMS"; ls -lh /var/lib/letmeknow/{membership,carrier}.db*; df -h /var/lib/letmeknow'
  ```
  Copy `$bk/membership.key` offline to encrypted personal storage.
- **Server cutover:**
  1. Run `deploy/release.sh 0.28.0 notes-0.28.0.md`.
  2. Deploy: `deploy/deploy.sh root@129.212.227.207 relay.letmeknow.dev spoj/letmeknow <run> v0.28.0 <sha>`.
  3. Verify: `deploy/check-backend.py deploy/backend.json v0.28.0` and `curl --http2 -fsS https://relay.letmeknow.dev/health`.
- **Site & fresh `#17.` groups:**
  1. Publish `site/` (`gh workflow run pages.yml --repo spoj/letmeknow -f release_tag=v0.28.0`) and bump external pins (`pi-letmeknow`, `claude-letmeknow`).
  2. Start fresh `0.28` sessions (`letmeknow-v17/`, sharing `device.json`) and create fresh `#17.` groups.

## A new service

A new service's state is made before its release, which names its key, by a binary built from `main` (`cargo build --release --target x86_64-unknown-linux-musl -p letmeknow`) and copied to the VPS. There, as root, into a directory that does not exist yet:

    ./letmeknow serve --initialize --domain relay.letmeknow.dev --state /var/lib/letmeknow.new
    chown -R letmeknow: /var/lib/letmeknow.new

It prints the new domain and public key: put the key in `deploy/backend.json`'s `directory` and in `crates/proto/src/links.rs`, and release. The directory is what the service publishes at `/.well-known/letmeknow.json` once it runs. A new key is a new service: groups of the old one do not move to it.

## Split-host carrier migration (single-URL consensus cutover)

Plane 1 (membership) and Plane 2 (carrier) run in the same binary by default (`--membership=true --carrier=true`) with separate SQLite files, worker semaphores, and in-flight/rate budgets. Under `0.28`, every group commits a single consensus-bound carrier URL per epoch (`Aad.carrier`), and `--advertise-carrier <URL>` publishes one canonical `https://` URL in `/.well-known/letmeknow.json`. To move Plane 2 onto a separate host without partitioning clients or losing unexpired acknowledged data:

1. **Boot Host B (carrier-only):**
   `letmeknow serve --domain sf1.letmeknow.dev --state /var/lib/letmeknow-sf1 --membership=false --carrier=true --sf-disk 65536`.
2. **Phase 1 (advertise Host B and migrate writers while keeping Host A online):**
   Update Host A with `--carrier=true --advertise-carrier https://sf1.letmeknow.dev` and matching `deploy/backend.json` (`"carriers": ["https://sf1.letmeknow.dev"]`). `Carrier::Directory` groups refresh the directory (`FRESH = 10 min`) and admins commit `Aad.carrier = https://sf1.letmeknow.dev` on the next epoch (or switch immediately with `letmeknow carrier directory` / `letmeknow carrier https://sf1.letmeknow.dev`). Migrate any `Carrier::Mailbox` groups pinned to Host A's URL and allow outstanding `#17.` invite links pointing at Host A to expire or be re-issued against Host B.
3. **Phase 2 (enforce a write cutoff on Host A, drain in-flight PUTs, and hold Host A read-only for the full TTL):**
   Do **not** start the retirement countdown when Host B is advertised, and do **not** rely on observing a temporarily quiet database as a substitute for closing writes (a pinned client or invite rendezvous can still land a fresh acknowledged PUT at any moment before writes are blocked).
   1. **Enforce a write cutoff:** block all new `POST /sf/1/put` requests at the reverse proxy / front door in front of Host A by returning **`507 Insufficient Storage` with header `X-Lmk-Full: disk`** (do **not** return `405` or `503`, because `0.28` clients count `405` toward the URL-wide circuit breaker and treat `503` as a URL-wide backoff, which would suppress `POST /sf/1/pull` and `POST /sf/1/watch` drains from Host A; `507` with `X-Lmk-Full: disk` backs off writes without tripping the read breaker or triggering bogus epoch rotations). Keep `POST /sf/1/pull` and `POST /sf/1/watch` open. *(Mixed-deployment note: older `0.27` clients count even `507` toward their URL breaker; finish migrating or draining `0.27` clients off Host A before enforcing the write cutoff.)*
   2. **Drain in-flight PUTs:** wait until every `POST /sf/1/put` accepted prior to the cutoff has completed (at least `120 s` to cover `SF_PUT_REQ_TIMEOUT`, or until active PUT connections reach zero).
   3. **Establish the last accepted write *after* the drain:** run `sqlite3 -readonly /var/lib/letmeknow/carrier.db "SELECT COUNT(*), COALESCE(MAX(created_at), 0) FROM items;"` and record `T_last = MAX(created_at)` (if `COUNT(*) == 0`, skip to Phase 3). Because new PUTs are enforced closed and in-flight PUTs have drained, no later acknowledged write can exist.
   4. **Hold Host A read-only for the full configured `--sf-ttl-hours` (7 days default) *after* `T_last`** so every acknowledged item — including prior-epoch `EvictPull` drains, `Carrier::Mailbox` traffic, and invite rendezvous — remains readable for its entire retention window.
4. **Phase 3 (retire Host A carrier only after zero live rows remain):**
   Once the full configured TTL has elapsed after `T_last` (post-cutoff and post-drain) and `sqlite3 -readonly /var/lib/letmeknow/carrier.db "SELECT COUNT(*) FROM items;"` confirms **zero live rows** (after maintenance TTL expiry), flip Host A to `--carrier=false` and remove `/var/lib/letmeknow/carrier.db*` and `/var/lib/letmeknow/source.key`.

## Optional reverse proxy and zero-leak monitoring

- **Reverse proxy (self-hosters):** Disable access logs (`access_log off` in nginx; omit `log` in Caddy). Set `client_max_body_size 20m` (Caddy `max_size 20MB`), `proxy_buffering off`, `proxy_request_buffering off`, and `proxy_read_timeout 180s` (Caddy `response_header_timeout 45s` > `25 s` `/sf/1/watch` hold). Cloudflare Proxy works natively on `/sf/1/*`. Because `letmeknow serve` attributes live carrier storage to the TCP peer address, set `--sf-source-mib 0` (or an explicit generous limit) behind Cloudflare or a reverse proxy so proxied clients sharing one proxy IP do not collide on the default `sf_disk / 16` per-source cap.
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
| `--advertise-carrier <URL>` | `https://<domain>` (if `--carrier=true`) | single canonical `https://` carrier base URL published in `/.well-known/letmeknow.json` |
| `--carrier-state <PATH>` | `--state` | directory holding `carrier.db` |
| `--disk <MiB>` | 4096 | `membership.db` pages and WAL; appends past it are refused as quota |
| `--retention <days>` | 7 | days a membership log is kept after its first entry, 7 to 25 |
| `--mib-at-once-in-all` | 256 | membership bytes in flight over all sources |
| `--sources` | 1048576 | sources each rate limit tracks; new ones past it are refused |
| `--sf-disk <MiB>` | 16384 | logical storage cap for `carrier.db` (TTL-only expiry; returns `507 Insufficient Storage` with `X-Lmk-Full: disk` when still over cap, never evicting unexpired rows); also determines the default per-source live-byte cap (`sf_disk / 16`: `1 GiB` default, `192 MiB` at `3072 MiB`) |
| `--sf-source-mib <MiB>` | `sf_disk / 16` | maximum live carrier payload bytes held across all tags per source (IPv4 `/32` or IPv6 `/48`, keyed by HMAC-SHA256 under `<carrier-state>/source.key` outside `carrier.db`; returns `507` with `X-Lmk-Full: source`); set `0` to disable behind Cloudflare or a reverse proxy where all users share one peer IP |
| `--sf-min-free <MiB>` | `max(1024, fs_total/10)` | hard OS partition free-space floor for `carrier.db` (TTL-only expiry; returns `507` with `X-Lmk-Full: disk` when a write would drop free space below it, never evicting unexpired rows) |
| `--sf-ttl-hours <H>` | 168 | uniform blob retention TTL in hours (1 to 720) |
| `--sf-mib-at-once <MiB>` | 64 | carrier bytes in flight from each source (keep `>= 48` so one client can run 2 concurrent `16 MiB` ops) |
| `--sf-mib-at-once-in-all <MiB>` | 512 | carrier bytes in flight over all sources |
| `--sf-watches-total` | 16384 | concurrent `/sf/1/watch` long-polls over all sources |
| `--sf-put-mib-per-day <MiB>` | 2048 | carrier bytes each source may PUT per day (independent of `--sf-source-mib`, which defaults to `sf_disk / 16`) |
| `--max-connections` | 4096 | concurrent TLS connections over all clients |
| `--max-connections-per-ip` | 64 | concurrent TLS connections per source (IPv4 `/32` or IPv6 `/48`) |

Per source means an IPv4 `/32` address or an IPv6 `/48` prefix across all rate, connection, and live carrier storage (`--sf-source-mib`, default `sf_disk / 16`) limits, so a single IPv6 `/48` allocation cannot exhaust the carrier or bypass quotas by rotating addresses; set `--sf-source-mib 0` behind a reverse proxy or Cloudflare where clients share one peer IP.

## Sizing

- **Personal VPS (`deploy/letmeknow.service`, 1 vCPU, 1 GB RAM, 10 GB SSD):** `--disk 2048 --mib-at-once-in-all 64 --sources 32768 --max-connections 1024 --sf-disk 3072 --sf-min-free 1024 --sf-source-mib 1024 --sf-mib-at-once 48 --sf-mib-at-once-in-all 128 --sf-watches-total 2048` (`LimitNOFILE=65536`, `MemoryHigh=700M`, `MemoryMax=850M`). Setting `--sf-mib-at-once 48` allows a single client to overlap two `16 MiB + 128 KiB` transfers (`32.25 MiB`) while keeping combined Plane 1 + Plane 2 in-flight buffers (`64 + 128 = 192 MiB`) safely inside `1 GB` RAM. `--sf-source-mib 1024` gives a multi-device NAT household `1 GiB` of live 7-day storage (`1/3` of `--sf-disk 3072`) while still bounding any single source; on multi-tenant hosts, keep the default `sf_disk / 16`, size `--sf-disk` generously (for example `>= 24576`), and optionally lower `--sf-put-mib-per-day` (for example `<= sf_disk / 56`) so sustained churn stays bounded.
- **Team (`2 vCPU, 4 GB RAM, 50 GB NVMe`):** `--disk 16384 --sf-disk 24576`.
- **Public 100,000 active devices (`4–8 cores, 16–32 GB RAM`, `LimitNOFILE=262144`):** Each device starting 10 sessions a day in two groups and sending ~20 messages produces ~2.5 million membership appends/day (~29/s average, ~290/s peak) and ~255 reads/s average (~2,500/s peak). A week of membership entries is ~140 GB (`--disk 204800` on a 250 GB datacenter SSD with power-loss protection, ~3 ms sync latency); run `carrier.db` on a separate NVMe via `--carrier-state` or split Plane 2 onto dedicated carrier hosts. `crates/membership/tests/load.rs` benchmarks the membership store (`cargo test --release -p lmk-membership --test load -- --ignored --nocapture`).

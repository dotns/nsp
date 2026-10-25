# 20261025-0507-outline-node-migration Migrate newv outline nodes to nsp

- **status**: implementing
- **createdAt**: 2026-10-25 05:07
- **approvedAt**: 2026-10-25 05:35
- **relatedTask**: 20261025-0454-outline-node-migration

## Context

Last plan of the newv OL migration series; depends on
`20261025-0507-ss-legacy-aead-keys`, `20261025-0507-ss-udp-split-marking`,
`20261025-0507-upstream-wg-tunnel` and `20261025-0507-newv-outline-mode`.
The changes are in the deploy repository (no PMA docs of its own), so they
are tracked here.

Pilot host 124.71.35.6 (`ecs-f8dc-0032`, Huawei Guangzhou ECS, 2 vCPU,
3.4 GiB, Ubuntu 24.04, kernel 6.8 with the `wireguard` module, docker 26.1;
SSH root with `id_devenv`):

- One container `OTGZHW_HKSG_TUN_CN2XX_124.71.35.6_OL_10001`
  (`newv.xyz/newv/outline:2.0.8`, privileged, network `outline`
  172.27.199.0/24 at .199, restart `always`, bind
  `/etc/<name>:/etc/outline`). It holds 99 keys; about 1.4 Mbit/s on average
  over 91 days.
- Host rules not owned by docker: `nat PREROUTING -p tcp|udp --dport
  11000:19999 -j DNAT --to-destination 172.27.199.199:11000-19999/11000`.
  Stopping the container does not remove them; they must go before nsp
  serves the range on the host and come back on rollback.
- Docker publishes `40387 -> 9092` (outline Prometheus metrics); no scraper
  connection was seen.
- Tunnel: `PEER_ENDPOINT=10.177.100.148:30387`, `BTUN0_PORT=20387`. The
  key pair is the default in `/work/srv/btun/start_btun.sh` (not overridden
  by env on the pilot).
- DNS: coredns DoT to `122.9.201.129` and `116.63.80.186` with
  `tls_servername www.example.net` and a client certificate
  (`/work/srv/coredns/{ca/ca.pem,client/server.pem,client/server-key.pem}`).
- The management host 116.63.79.245 logs in over SSH (password) every
  3 minutes and runs `docker exec <container> ... sync_user_info()`. During
  the 2026-10-23 WG migration something restarted stopped newv containers
  20-30 s after the cutover.
- `node_info` today returns the same 99 users as `config.yml`.

Deploy today (`roles/nsp`): bridge network by default; publishes single
ports (`vars/main.yml:47-56`); sets `net.ipv4.ip_forward` as a container
sysctl; `[newv]` rendered from `nsp_newv_*` for WG only; other settings go
through `nsp_config_toml` and `nsp_dns_files`. Migration helpers
(`.local/bin/migrate-port.sh`, `tools/newv-migrate`) are WireGuard-only.

## Proposal

1. **Network mode `host` for OL nodes.** Publishing 9,000 ports through
   docker is impractical, and the old node's hand-made DNAT is what this
   replaces. In host mode nsp binds the key ports directly; its split rules
   only affect marked sockets. The role omits `published_ports` and
   `sysctls` in host mode (docker refuses net sysctls there; SS needs no
   forwarding) and binds the admin listener to `nsp_admin_bind`.
2. **Role variables and template** (`roles/nsp`):
   - `nsp_ss_port_range`, `nsp_ss_limit_upload`, `nsp_ss_dns_server`;
   - `nsp_upstream_*` (interface, address, listen port, MTU, peer key,
     endpoint, keepalive; private key from the vault);
   - `nsp_split_*` (`interface_cn`, `interface_default`, marks on);
   - `nsp_newv_mode` and `nsp_newv_ol_*` (api URL, MGMT secret in the
     vault, rates);
   - DNS: loopback listener with the two DoT upstreams and the node's
     certificates through `nsp_dns_files`.
   - `modprobe wireguard` plus `/etc/modules-load.d/wireguard.conf` when the
     upstream backend is kernel.
3. **Inventory** (gitignored `inventories/sg-test/hosts.yml`): group
   `newv_ol_nodes`; per host `nsp_newv_route_id` taken from the container's
   `ROUTE_ID` (never assumed), the tunnel endpoint from `PEER_ENDPOINT`, the
   line API from `LINE_SERVER_API`.
4. **`tools/newv-ol-survey`** (committed, runs on the host): prints the
   container's env-derived settings and checks that
   `md5(MGMT_SECRET+id+group+port)` reproduces every `config.yml` password
   with the group from a live `node_info`, and that the `node_info` and
   `config.yml` user sets match. A mismatch blocks the migration (it would
   mean lost or changed keys).
5. **`.local/bin/migrate-ol.sh <inventory host>`** (same conventions as
   `migrate-port.sh`; new file, never edited while a loop runs it):
   1. survey (step 4), abort on mismatch;
   2. `docker update --restart=no` and stop the container; save and delete
      the two host DNAT rules;
   3. `ansible-playbook playbooks/nsp.yml --limit <host>`;
   4. `conntrack -D` for TCP and UDP on 11000-19999;
   5. verify: nsp synced every key; a chacha20 `sslocal` with one key
      reaches an IP echo service abroad (source must be the BTUN egress,
      156.146.53.88 on the pilot) and in China (source 124.71.35.6); a UDP
      DNS query through the key resolves; `line_info` and `traffic_info`
      returned 200; `nsp_upstream_up` is 1.
6. **`.local/bin/rollback-ol.sh <inventory host>`**: stop nsp, re-add the
   DNAT rules, `docker start` the container and restore restart `always`.
7. **Pilot watch** (first 30 min, then next day): `docker events` for any
   start of the old container, management SSH sessions and the result of
   their `docker exec`, line server reports, client counts against the
   pre-cutover baseline, CPU and memory on the 2-vCPU host.
8. **Fleet**: after a day on the pilot, the remaining OL nodes one at a
   time. The node list needs the owner (yimingroup-18 serves 36 BTUN tunnels
   of this line, so about 36 nodes of this kind).

## Risks

- The management host's 3-minute `docker exec` fails after the cutover. If
  the management side then recreates or restarts the container, the old
  DNAT is gone but the container would fight nsp for the BTUN session
  (same key). The pilot watch decides whether a further step is needed.
- Downtime is the cutover itself (about a minute); a slot that fails to
  bind fails the deploy, and rollback brings the old node back.
- tc on the host's eth0 root (download shaping) replaces the host's root
  qdisc; the host serves nothing else.
- Any newly sold key in the cutover window appears with the next pull.

## Scope

Deploy repository: role defaults/vars/tasks/template (~150 lines),
`tools/newv-ol-survey` (~150), `migrate-ol.sh` and `rollback-ol.sh`
(~120, gitignored), inventory entries, `docs/newv-migration.md` OL
section (~80). nsp repository: none beyond plans 1-4.

## Alternatives

- Bridge network with a deploy-managed DNAT range to a fixed container IP
  (what the old node did): keeps nsp's rules in its own namespace, but needs
  a persistent rule outside docker and a fixed address. Kept as the fallback
  if host mode shows a problem on the pilot.
- Importing keys from `config.yml` instead of pulling: unnecessary, the
  backend is the source of truth and the survey proves the derivation
  matches.

## Annotations

(none)

# Hosted gateways on a GCE VM instead of Cloud Run

**Status:** Proposed. Built for dev (D-NEXT): `infra/modules/gateway-vm/`,
`infra/gateway-vm/`, switched on in `infra/env/dev.tfvars` with both gateways
still on Cloud Run. Nothing is applied to prod.
**Date:** 2026-12-26
**Related:** [hosted-runtimes.md](hosted-runtimes.md) (Phase 0),
[docs/runbooks/hosted-gateways.md](../runbooks/hosted-gateways.md) ("Gateway VM"),
[dev rollout playbook](../runbooks/gateway-vm-dev-rollout.md),
D39, D157, D158, D159, D160. Prior art: `overfolder/overfolder`
`docs/design/vm-hosting.md`, `infra/iac/vm.tf`, `infra/vm/`.

---

## Summary

The WhatsApp and Telegram gateways must stay connected, so each one costs a
whole always-on Cloud Run vCPU (~$53/month) while using a fraction of it. Dev
now runs both. This design moves them onto **one small Shielded VM per
environment** and keeps everything that makes them safe today:

| Concern | Cloud Run today | On the VM |
|---|---|---|
| Session store | Postgres on the gateway Cloud SQL instance (D158) | **The same database**, unchanged |
| One process per session | The runtime's Postgres advisory lock | The same lock: it also makes the move safe |
| Who may call | Cloud Run IAM: API's ID token for `https://<domain>` (D159) | **The same token, checked at the VM's edge** (`idtoken-verify`) |
| Gateway key, session tokens, 2FA header | `X-Gateway-Key`, `Authorization`, `X-Telegram-Password` (D157, D160) | Unchanged, end to end |
| Sandbox | gVisor per service | gVisor (`runsc`) per container |
| Service-account token | Each gateway has its own role-less account | **No container reaches the metadata server** |
| Private network | Direct VPC egress fenced to the DB's `/32` (D158) | Per-bridge iptables: DB `/32` on 5432 only, for the gateway that has a DB |
| TLS, hostnames | Domain mapping, Google-managed certificate | Caddy + Let's Encrypt, same hostnames |
| Deploys | `tofu apply` → new revision | `tofu apply` → instance metadata → converged within a minute |

**The API does not change.** It keeps dialing `https://<domain>/mcp` with the
same headers, and its Terraform wiring (`OVERSLASH_PLATFORM_GATEWAY_<ID>_*`,
`_IAM_AUDIENCE`, `<ID>_MCP_URL`) is derived from the same entry as before.
What moves is DNS: the domain's CNAME to `ghs.googlehosted.com` becomes an A
record to the VM.

## Cost (USD/month, dev)

List prices from Google's pricing pages (checked 2026-12-25; the pages show
the default Tier 1 rows, and europe-west1 is Tier 1). 730 hours.

| | Cloud Run now (WhatsApp + Telegram) | Gateway VM |
|---|---|---|
| WhatsApp: 1 vCPU, 1 GiB, CPU always allocated (`$0.000018`/vCPU-s, `$0.000002`/GiB-s) | 52.6 | – |
| Telegram: same shape | 52.6 | – |
| `e2-small` (2 vCPU burst, 2 GB) | – | ~13.5 |
| Boot 20 GB + data 20 GB pd-balanced (`$0.10`/GB) | – | 4.0 |
| Snapshots, 7 daily incrementals (`$0.05`/GB) | – | ~0.5 |
| Static external IP (`$0.005`/h) | – | 3.7 |
| Gateway Cloud SQL `db-f1-micro` + 10 GB SSD + backups (kept) | 9.9 | 9.9 |
| **Total** | **~115** | **~31.6** |

About **$83/month saved in dev**, and the same again in prod once its
gateways exist (prod has none yet). A third always-on gateway costs ~$0 on
the VM against ~$53 on Cloud Run.

- `e2-small` is half of the ~$27 Overfolder recorded for `e2-medium`. That is
  in line with the us-central1 list price (~$12.2), but it was not read from
  a europe-west1 price list. Check it on the first billing report.
- The Cloud Run free tier is already used up by the API, which also bills by
  instance at `min_instances = 1`.

## Placement: one switch per gateway

Each `hosted_mcp_gateways` entry gets `placement`:

```
cloudrun ──► vm_proxy ──► vm
 today       VM takes the   container on the VM,
             domain, proxies Cloud Run service removed
             to Cloud Run
```

| `placement` | Cloud Run service | On the VM | DNS of `<domain>` |
|---|---|---|---|
| `cloudrun` (default) | serves | nothing | CNAME `ghs.googlehosted.com` |
| `vm_proxy` | serves (via its `run.app` URL) | Caddy site: verifies the token, forwards to `run.app` with the token | A → `gateway_vm_ip` |
| `vm` | **removed** (service, domain mapping, invoker grant) | Caddy site → local container | A → `gateway_vm_ip` |

**Why `vm_proxy` exists.** DNS and the session store must not move at once.
In `vm_proxy` the VM takes the domain's traffic while the session stays on
Cloud Run. Cloud Run accepts the API's token on its `run.app` URL because D159
put `https://<domain>` in the service's `custom_audiences`. So DNS can move,
propagate and get its certificate with no downtime and nothing at stake.
Only then does `vm` move the session. That step takes seconds and needs no
DNS change.

**Why the store move is safe.** whatsapp-mcp-docker and the Telegram fork
each hold a Postgres advisory lock per store while they run (`LOCK_WAIT`,
hosted-gateways.md). Both sides use the same database. In the `vm` apply, the
VM container starts and waits on the lock. Cloud Run's instance stops when
its service is deleted, its connection closes, Postgres releases the lock,
and the VM takes over with every session intact. Nobody pairs again. The two
never serve one session at the same time, whatever order the apply runs in.
Calls in that window get `503 instance_lock_wait`, for seconds.

**Why the Cloud Run service is removed, not scaled to zero.** Overfolder found
that Cloud Run test-boots every new revision even at zero instances, and
keeps an always-on instance around at `min = 0`. Here a test boot would wait
on the lock held by the VM and fail the apply. Rollback recreates the service
(below).

## Design on the VM

`infra/modules/gateway-vm/` creates the VM. `infra/gateway-vm/` holds what runs
on it, shipped as instance metadata.

| File | Role |
|---|---|
| `startup.sh` | Every boot: data disk, `docker.io` + compose v2 from Ubuntu's archive, gVisor from its signed apt repository, Ops Agent, unattended reboots at 03:00 when a patch needs one, the firewall unit (before Docker), the deploy timer, and a weekly `ovs-docker-prune` timer (unused images and build cache older than 7 days; never volumes) |
| `ovs-deploy` | Every minute: converges the VM onto `ovs-config` (below). Also `--firewall-only`, run before `docker.service` at boot |
| `idtoken-verify.py` | Cloud Run IAM's check, for Caddy's `forward_auth` (below) |
| `ops-agent.yaml` | Container logs to Cloud Logging with `labels.compose_service`; host metrics, memory included |
| `test_idtoken_verify.py` | The verifier's tests: `python3 -I infra/gateway-vm/test_idtoken_verify.py` (needs `openssl`) |

**`ovs-deploy`** (stdlib Python, modelled on Overfolder's `ovf-deploy`) reads
`ovs-config` from metadata. That is one JSON object rendered by tofu: the
gateways placed on the VM, with mode, domain, image digest, port, env, secret
IDs, memory cap and data uid. It generates the compose project and the
Caddyfile from it. No compose file ships, because the set of services follows
the placements. Secrets are read from Secret Manager into `/run/ovs/env.json`
(tmpfs, `0600`) when the config changes, at boot, or on `--force`, which is
when Cloud Run would read them. `docker compose up -d --remove-orphans` then
recreates only what changed and removes a gateway that left the VM. A new copy
of `ovs-deploy` or `startup.sh` in metadata replaces itself without a reboot.

### Edge: Caddy and the ID token check

Caddy (digest-pinned, through the Artifact Registry Docker Hub mirror) owns
ports 80/443 and gets a Let's Encrypt certificate per domain once its DNS
points at the VM. Per site, inside one `route` (so the order is the written
one):

1. `request_header -X-Ovs-Audience`: a client cannot send it.
2. With `require_iam`: `forward_auth idtoken-verify:9000`, with
   `header_up X-Ovs-Audience https://<domain>` set per site.
3. `vm`: `request_header -X-Serverless-Authorization`, then
   `reverse_proxy <gateway>:<port>` (`flush_interval -1`, for streamed MCP
   responses). `vm_proxy`: `reverse_proxy https://<run.app>` with its own
   `Host`, token kept.

**`idtoken-verify`** accepts a request only if `X-Serverless-Authorization`
holds a Google ID token that meets all of these:

- signed RS256 by a key in Google's JWKS (cached; a refetch on an unknown
  `kid` at most every 5 minutes);
- `iss` `accounts.google.com`;
- `aud` exactly the site's audience, which must also be in
  `ALLOWED_AUDIENCES`;
- `exp` and `iat` valid, within 60 s of skew;
- `email` the API's service account, with `email_verified`.

The API already sends exactly that (D159: metadata server, `format=full`).
It is stdlib Python: the RSA PKCS#1 v1.5 check rebuilds the whole expected
encoded message and compares it in constant time, so it parses no padding
or ASN.1. Tests sign tokens with an independent signer (`openssl`) and cover
forged keys, tampered claims, `alg: none`/HS256, wrong or list audiences,
expiry, issuer and email. It was also checked against a real Google-signed
token and the live JWKS. Without `require_iam` the site skips step 2, as Cloud
Run did with IAM off.

### Isolation

| Threat | Control |
|---|---|
| A gateway steals the VM's identity | `OVS-FWD` (in `DOCKER-USER`) drops `169.254.0.0/16` from every `ovs-*` bridge. The rules go in before `docker.service` at boot (`ovs-firewall.service`) and are re-applied every minute. The VM's account is the host's alone: `logWriter`, `metricWriter`, `artifactregistry.reader` on the mirror, `secretAccessor` on exactly the secrets of the gateways in `vm` placement. |
| A gateway reaches our private network | `OVS-FWD` drops RFC1918, CGNAT and loopback from `ovs-*`. The only exception is a `vm` gateway with `database = true`, which may reach the gateway DB's `/32` on 5432. The VM also carries the D158 tag, so the VPC firewall enforces the same fence one layer out. |
| A gateway reaches the host | `OVS-IN` drops everything from `ovs-*` to the host (sshd, the Ops Agent). |
| One gateway reaches another | One bridge per gateway (`ovs-whatsapp`, `ovs-telegram`). Docker isolates bridges, and only same-bridge traffic is allowed through `OVS-FWD`. Caddy joins each bridge. |
| Container escape | gVisor (`runsc`). Also read-only rootfs, `cap_drop: ALL`, `no-new-privileges`, `pids_limit`, `mem_limit`, the image's non-root uid (1000 for both). |
| One gateway reads another's files | `/var/lib/ovs-gateways/<gateway>` is `0700`, owned by that gateway's uid, and mounted only into it. Secrets are only in that gateway's environment. |
| DNS through the metadata server | Gateways get their own `resolv.conf` (public resolvers), which also avoids depending on Docker's `127.0.0.11` resolver from inside a gVisor sandbox. |
| Inbound | Firewall: 80/443 from anywhere to the VM's tag, 22 only from IAP. OS Login, project SSH keys blocked, Shielded VM. |

**What is lost compared with Cloud Run.** A gVisor escape lands on our host
and reaches the other gateway's secrets. On Cloud Run it would land on
Google's. gVisor keeps that a sandbox escape, not an application bug. The
host goes in the CASA inventory, as Overfolder's did.

The verifier and Caddy run on `runc`: they hold no tenant data or secret.
The verifier needs only the public JWKS.

## Store

Both gateways keep their Postgres store on the gateway Cloud SQL instance
(D158). That is now true of Telegram as well (its fork's `hosted_sessions`
tables, D160's PR). The VM changes nothing there:

- **PITR stays.** Restoring a day-old WhatsApp store would roll back Signal
  ratchets, pre-keys and app-state keys. That costs a degraded inbox for
  every tenant and a re-pair for some, so disk snapshots are not an
  acceptable backup for it.
- **The lock stays,** and it is what makes `vm` safe (above).
- **The VM is disposable.** Its data disk holds Caddy's certificates and the
  WhatsApp media cache (`DATA_DIR=/data` via `vm_env`, on disk instead of
  Cloud Run's in-memory `/tmp`), plus Telegram's working copy. Daily
  snapshots cover them, and losing them costs a certificate reissue and some
  re-downloads.

Rejected for now: Postgres or SQLite on the VM. It would save ~$10 a month,
and in exchange every user re-pairs (there is no store copy tool), backups
drop to daily snapshots, and the lock-based move is lost. D158's "isolated by
password only" caveat for two gateways on one instance is unchanged by this
design. Its remedy (a `postgresql`-provider root that revokes `CONNECT`) is
still the follow-up.

## Sizing

Measured on whatsapp-mcp-docker 0.10.2 (podman, SQLite):

| State | Memory |
|---|---|
| At rest, no sessions | 7.6 MB |
| +10 unpaired sessions | 23.8 MB |
| +50 unpaired sessions | 84.1 MB, so ~1.5 MB per unpaired session |

Dev's Cloud Run metrics showed about 17% of 1 GiB at peak with one paired
phone. That is an upper bound: on Cloud Run the media cache is in RAM, and
here it is on disk.

**Not measured yet: a paired session's own memory.** It needs a phone, so it
is the first thing to read on the dev VM (`docker stats`, or the container's
cgroup `memory.current`, before and after pairing, after history sync, and
after a day). The budget on `e2-small` (2 GB):

| | |
|---|---|
| Host: Ubuntu, dockerd, Ops Agent, Caddy, verifier, deploy loop | ~450 MB |
| gVisor overhead, two sandboxes | ~100 MB |
| Telegram, a handful of sessions | ~150 MB |
| Left for WhatsApp | ~1.3 GB, so **~20–40 paired** at 30–60 MB each |

`vm_mem_limit` (default `768m`) caps each gateway container. That is a
ceiling, not a reservation, so the caps add up to more than the VM has, on
purpose. Moving to `e2-medium` is one variable and about a minute of
downtime. Set `MAX_SESSIONS` from the measurement, not 200. Media now sizes
the data disk (`MEDIA_MAX_BYTES` × sessions): lower the per-session cap
rather than grow the disk.

## Operations

- **Deploys:** a new digest in tfvars changes `ovs-config`, and within a
  minute compose recreates that one container. It stops in up to 30 s, which
  gives the old process time to close its sockets and release the lock.
  `LOCK_WAIT` covers a race. Reconnecting takes a few seconds per session.
  WhatsApp and Telegram hold messages for an offline device and deliver them
  on reconnect (`getDifference` for Telegram).
- **Secret rotation:** Cloud Run reads `latest` per revision. Here,
  `sudo ovs-deploy --force` (or any config change) re-reads.
- **OS:** unattended-upgrades. A kernel update reboots at 03:00 UTC, about a
  minute down. E2 live-migrates through Google's host maintenance.
- **Disk:** every image bump leaves the old image on the boot disk.
  `ovs-docker-prune.timer` removes unused images and build cache older than
  7 days every Sunday, following Overfolder's #906 after its dev VM's boot
  disk filled. Container logs are capped at 20 MB × 5 per container.
  **`[P1] … Gateway VM High Disk Usage`** fires when any filesystem (boot or
  data, `device` names it) is over 80% for 15 minutes. It is a threshold
  policy on the Ops Agent's built-in `agent.googleapis.com/disk/percent_used`,
  not PromQL, so it is valid on the apply that creates the VM.
- **Other alerts:** none today for the gateways on either platform, so nothing
  goes silent. The follow-up adds VM CPU and memory alerts (GCE / Ops Agent
  metrics, safe on a first apply), a log-based "container restarting" alert,
  and an uptime check against a domain (an ID token is needed, so a
  synthetic monitor rather than a plain uptime check). Any PromQL policy
  goes behind an `*_alert_enabled` gate, per Overfolder's "fails the first
  apply" lesson.
- **Single zone:** as already for the zonal gateway DB. A zone outage means
  setting `gateway_vm.zone` and applying: a new VM in minutes, with sessions
  intact in Postgres.

## OVER-10 / D159

Shipped, and still needed. On Cloud Run it is the platform's check. On the
VM, `idtoken-verify` performs the same check on the same token, so the API
half of D159 is what keeps the VM's public edge closed to everyone but the
API. Its infra half (`invoker_iam_disabled`, the invoker grant) goes away for
a gateway in `vm` placement along with its service.

## Scope

- **WhatsApp, Telegram:** yes.
- **overfwd:** no. It is stateless, request-billed and scales to zero, so it
  costs cents.

## Staged plan

| Stage | What | Where |
|---|---|---|
| 0 | `gateway_vm.enabled = true`, both gateways `cloudrun`. The VM boots, firewall on, nothing served. | **dev, this PR** |
| 1 | Telegram: `vm_proxy`, A record, certificate. Then `vm`. Pair, receive, deploy without re-pairing. Measure memory. | dev |
| 2 | WhatsApp: the same two steps. Measure a paired session. | dev |
| 3 | CPU and memory alerts (the disk alert ships with the VM). Size `MAX_SESSIONS` and the machine type from stages 1–2. | dev |
| 4 | Prod: `gateway_vm.enabled`, gateways created directly with `placement = "vm"` (no Cloud Run step, nothing to migrate) and their A records. | prod |
| 5 | Delete `modules/cloud-run-mcp-gateway` and `vm_proxy` once nothing uses Cloud Run. | both |

The [dev rollout playbook](../runbooks/gateway-vm-dev-rollout.md) is stages 0–3 as an
ordered checklist with the expected plan of each apply. The runbook has the commands for
each stage, verification, and rollback.

## Alternatives considered

- **Private ingress** (no public IP; the API dials a pinned VPC address with a
  pinned CA). This removes the public edge entirely, but it needs an API
  change (an `_ADDR`/`_CA` override on platform credentials, admitted by
  `platform_gate`), Direct VPC egress for dev's API, and Cloud NAT. Once
  D159's token is checked at the edge, the public edge admits nobody but the
  API, which is what Cloud Run IAM offered. Private remains a later option if
  the edge itself becomes a concern.
- **Stay on Cloud Run, smaller.** Always-allocated CPU needs at least 1 vCPU,
  so each gateway costs at least ~$50.
- **GKE Autopilot.** Its pod minimums and cluster fee cost more than the VM,
  and nothing here needs a scheduler (hosted-runtimes.md Q38).
- **A Caddy build with a JWT plugin** instead of `idtoken-verify`. That means
  building and scanning our own Caddy, and the plugin is new supply chain.
  The verifier is ~200 lines of stdlib with tests.
- **Sharing Overfolder's VM.** That would put two products' secrets and
  identities on one host.

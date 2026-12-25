# Hosted gateways on a GCE VM instead of Cloud Run

**Status:** Proposed. Nothing is built or applied. Implementation gets its own issue once this is decided.
**Date:** 2026-12-25
**Related:** [hosted-runtimes.md](hosted-runtimes.md) (Phase 0), [docs/runbooks/hosted-gateways.md](../runbooks/hosted-gateways.md), D39, D157, D158. Prior art: `overfolder/overfolder` `docs/design/vm-hosting.md`, `infra/iac/vm.tf`, `infra/vm/`.

---

## Recommendation

Run every always-on hosted gateway on **one small GCE VM per environment**,
using Overfolder's convergence pattern, and **keep the gateway Cloud SQL
instance** (D158).

- **WhatsApp:** on the VM. Its store stays on `overslash-{env}-gateway-db`.
- **Telegram:** deploy it on the VM from the start, never on Cloud Run. Its
  Telethon sessions go in files on the VM's data disk.
- **overfwd:** stays on Cloud Run. It scales to zero and costs almost nothing.
- **Exposure:** private. The gateways get no public address. The API reaches
  them over the VPC, on an address pinned in its own config. No tenant can
  name that address (§ Exposure).
- **Isolation:** each gateway runs in its own gVisor container on its own
  bridge network. Containers cannot reach the metadata server. Per-bridge
  nftables rules replace Cloud Run's sandbox and the D158 firewall (§ Isolation).
- **OVER-10 (Cloud Run IAM):** park it. Its infra half only applies on Cloud
  Run. Its API half (a Google ID token) adds nothing once ingress is limited to
  the API's own VPC range (§ OVER-10).

Keeping Cloud SQL is what makes the migration safe. The VM uses the same
database as Cloud Run, so nobody pairs again. whatsapp-mcp-docker's Postgres
advisory lock guarantees that only one process holds a session, whatever
order the operator gets wrong (§ Migration). The SQLite-on-disk option saves
about $10 more per month, but it costs every user a re-pair and up to a day
of ratchet state on a restore. It stays a later option, not this step.

## Cost per environment (USD/month)

At 730 hours a month, using the list prices on Google's pricing pages
(checked 2026-12-25). None of those pages shows a europe-west1 row of its
own. Cloud Run lists europe-west1 as Tier 1, which is the default row.

| | Cloud Run now | **VM, Cloud SQL kept (private)** | VM, Cloud SQL kept (public IP) | VM, store on disk |
|---|---|---|---|---|
| WhatsApp gateway compute: 1 vCPU, 1 GiB, CPU always allocated (`$0.000018`/vCPU-s, `$0.000002`/GiB-s) | 52.6 | – | – | – |
| `e2-small` (2 GB) | – | ~13.5 | ~13.5 | ~13.5 |
| Boot disk 20 GB + data disk 10 GB, pd-balanced (`$0.10`/GB) | – | 3.0 | 3.0 | 3.0 |
| Snapshots, 7 daily incrementals of a mostly-idle 10 GB disk (`$0.05`/GB) | – | ~0.5 | ~0.5 | ~0.5 |
| Static external IP (`$0.005`/h) | – | – | 3.7 | 3.7 |
| Cloud NAT: gateway (`$0.0014`/h) + its IP (`$0.005`/h) + traffic | – | ~5.0 | – | – |
| Gateway Cloud SQL `db-f1-micro` (`$0.0105`/h) + 10 GB SSD (`$0.17`/GB) + backups | 9.9 | 9.9 | 9.9 | – |
| **Total** | **~62.5** | **~31.9** | **~30.6** | **~20.7** |
| Adding an always-on Telegram gateway | +~52.6 | ~0 if it fits; +~13.5 to go to `e2-medium` | same | same |

Notes:

- **`e2-small` is not checked against a price list.** Google's E2 price page
  was too large to fetch. The figure is half of the ~$27 Overfolder recorded
  for `e2-medium` in europe-west1, and it is in line with `e2-small`'s
  us-central1 list price of about $12.2. Check it on the first month's
  billing report after stage 0.
- **The Cloud Run free tier** (240k vCPU-s and 450k GiB-s a month) is already
  used up by the API, which also bills by instance at `min_instances = 1`. So
  the table leaves it out.
- **Dev only, today.** Prod has no hosted gateway yet. In prod the table shows
  costs avoided, not savings. WhatsApp and Telegram on Cloud Run would cost
  ~$115 per month there. On the VM they would cost ~$32.
- **Private costs ~$1.3 more than public.** Cloud NAT and its IP replace the
  static IP. The dev API gets Direct VPC egress, which has no charge of its
  own. Prod's API already has a connector on the VPC.

## 1. Store

| | Cloud SQL (kept) | Postgres container on the VM | whatsapp-mcp-docker SQLite on the data disk |
|---|---|---|---|
| Cost | ~$9.9 | ~$0 (memory on the VM) | ~$0 |
| Backup | Daily backups + 7 days of PITR | Daily crash-consistent disk snapshots | Daily crash-consistent disk snapshots |
| Worst-case loss | Minutes | Up to a day | Up to a day |
| Migration from today | None: same DSN, same data | Dump/restore, with Cloud Run stopped | **Every user pairs again** (no SQLite ↔ Postgres copy tool) |
| VM is disposable | Yes, it holds only the media cache | No | No |
| Zone outage | Recreate the VM in another zone, sessions intact | Restore a snapshot | Restore a snapshot |
| Isolation | D158's `/32` firewall (allow 5432 to that IP, deny all other private addresses) | A container on the gateway's network | Files in the gateway's own volume |

**What losing recent WhatsApp state does.** A whatsmeow store holds two
kinds of key. The linked device's identity and noise keys are fixed at
pairing, so a day-old copy still logs in and stays linked. Signal session
ratchets, pre-keys and app-state sync keys change with every message. A
restore rolls them back. Contacts' phones then send to ratchet positions the
device no longer has. Messages in that window show as "Waiting for this
message" until whatsmeow's retry receipts rebuild each session. Pre-keys may
be handed out twice, and app-state (contact names, pins, mutes) may refuse
to sync until it is fetched again in full. Messages that arrived after the
snapshot are gone from the cache, and history sync recovers only part of
them. A session can usually be saved without re-pairing, but not reliably.
"Restore from snapshot" means a degraded inbox for every tenant and a re-pair
for some. PITR avoids all of that, which is worth $10 a month.

**Telegram is different.** A Telethon session is one MTProto auth key, fixed
at login, plus an update cursor. A day-old file logs in, and `getDifference`
catches up on what it missed. So snapshots are enough. Files on the data disk
also avoid D158's "a second database-backed gateway needs its own instance".
This needs OVER-13's fork to keep a file-backed session store in hosted mode,
next to its S3 mode, with hashed names as there.

**Decision:** WhatsApp → Cloud SQL, as today. Telegram → files on the data
disk. Postgres on the VM gives the snapshot downside without making
migration easier, so it is rejected.

## 2. Exposure

**Yes, the API can reach the VM privately.** That is the recommendation.
It needs four things:

1. **A path from the API to the VPC.** Prod already has one: its VPC
   connector (`use_private_vpc = true`). Dev's API is not on the VPC. It gets
   Cloud Run Direct VPC egress (`PRIVATE_RANGES_ONLY`) onto the VPC that D158
   already created, from its own small subnet with a network tag. That costs
   nothing beyond the addresses it uses, and the API's internet traffic is
   unchanged. Alternative: a connector on dev too (~$7), as prod has.
2. **An ingress rule that names the API.** Only that source reaches the VM's
   port 443: the API's tag under Direct VPC egress, or the connector's
   subnet. Nothing else does, not even other VMs on the VPC. The VM has no
   external IP. Egress to WhatsApp and Telegram goes through Cloud NAT. SSH
   goes through IAP only, as in Overfolder.
3. **A pinned address in the API, for admitted requests only.** The SSRF
   guard refuses RFC1918 by design. `OVERSLASH_SSRF_ALLOWED_CIDRS` is the
   wrong tool, because it opens the range to *every* tenant URL. Instead,
   each platform credential gets an optional
   `OVERSLASH_PLATFORM_GATEWAY_<ID>_ADDR=10.0.1.10:443`. When `platform_gate`
   admits a request (D157: shipped template, exact endpoint, own actions),
   the send path dials that address for the credential's host. It reuses
   the same `resolve` pin `ssrf_guard` already uses, so DNS is never asked.
   A request that is not admitted resolves the host normally. If that
   resolves to a private address, the guard refuses it as before. The
   template URL (`https://whatsapp.mcp.dev.overslash.com/mcp`), the host
   pin and D157's endpoint match all stay the same. Terraform derives
   `_ADDR` from the same entry as `_HOST`, so the two cannot drift. The
   public DNS record can then be deleted.
4. **TLS on a private address.** Let's Encrypt's HTTP-01 challenge needs the
   public internet, and DNS-01 needs an API for overslash.com's zone, which
   is at the registrar and outside GCP. So Caddy serves a certificate from
   its own CA (`tls internal`), with the root made by Terraform and kept in
   Secret Manager. The API trusts that root for this host only
   (`OVERSLASH_PLATFORM_GATEWAY_<ID>_CA`). Google encrypts VPC traffic at
   the network layer anyway, so this is defence in depth, but it keeps CASA's
   "TLS everywhere" true without an exception.

This is a small API change: a pinned address plus a CA, on a path D157
already gates. It is the only Overslash code this design needs.

**If it has to stay public** (for example to ship stage 0 before the API
change): Caddy with Let's Encrypt on a static IP, routing only `/mcp`,
`/media*` and `/healthz`, plus `X-Gateway-Key` as today. That leaves the
dev gateway's current exposure: scanned within hours, every request refused
by the container with 401. Cloud Run IAM's job, rejecting requests before
they reach our code, would move to Caddy checking OVER-10's Google ID token
(`aud = https://<domain>`, `email = <api-sa>`, signed by Google's JWKS). That
needs a Caddy build with a JWT plugin, or a small `forward_auth` verifier.
Either is new supply chain. A firewall on source address alone does not
work: the API's internet egress has no fixed IP. Public is acceptable for dev
stage 0 only. Prod should not go live on it.

## 3. Isolation

Cloud Run gives each gateway a gVisor sandbox, its own service account, and
(D39/D158) no route to anything private except its database. On one VM each
of those becomes something we configure:

| Cloud Run gives | On the VM |
|---|---|
| A gVisor sandbox per service | `runsc` as the Docker runtime for every gateway container (systrap platform: needs no nested virtualisation, works on E2). Caddy may use `runc`. |
| Its own role-less service account | **No container gets a token.** An nftables rule in `DOCKER-USER` drops `169.254.169.254` (and `metadata.google.internal`) from every bridge. gVisor's netstack sends through the bridge, so the rule applies there too. Only host processes (the deploy loop, the Ops Agent) use the VM's account. That account has `logging.logWriter`, `monitoring.metricWriter`, `artifactregistry.reader` on the mirror and on our repo, and `secretAccessor` on each gateway's secrets. It has nothing else. |
| Secrets as env from Secret Manager | The deploy loop reads them on the host into `/run/ovs/<gateway>.env` (tmpfs, `0600` root), as Overfolder's `ovf-deploy` does. Each file is mounted into its own container only. Nothing goes into metadata. |
| Separate filesystems | One volume per gateway under `/var/lib/overslash/<gateway>`, owned by that gateway's own uid (WhatsApp 1000, Telegram e.g. 1001). Read-only rootfs, `cap_drop: [ALL]`, `no-new-privileges`, non-root user. |
| Separate network namespaces | One bridge per gateway, with `enable_icc=false`. Docker's isolation chains already block traffic between bridges. Caddy joins each gateway's bridge to proxy to it. A gateway can reach Caddy but not another gateway. |
| D158's egress fence (allow the DB's `/32`, deny RFC1918/CGNAT) | VPC firewalls see the VM, not its containers, so the fence moves onto each bridge as nftables rules. Drop RFC1918, CGNAT, link-local and the VM's own address. Allow only WhatsApp's bridge to reach the gateway database's `/32` on 5432. Allow the internet. The D158 VPC rules stay on the VM's tag as the outer layer. |
| Memory and CPU limits per instance | `mem_limit`, `cpus`, `pids_limit` per container, so one gateway cannot OOM the other. The kernel OOM killer then picks inside one container's cgroup. |

What this does not give: a kernel exploit that escapes gVisor reaches the
host, and so every gateway's tmpfs secrets and the VM's account. On Cloud
Run the same escape would land on Google's infrastructure instead. That is
the real loss of the move. gVisor keeps it a sandbox escape, not an
application bug. Record the host in the CASA inventory, as Overfolder did.

## 4. Sizing

**Measured** (whatsapp-mcp-docker 0.10.2 under podman, SQLite store,
2026-12-25):

| State | Memory |
|---|---|
| Process at rest, no sessions | 7.6 MB |
| +10 unpaired sessions | 23.8 MB |
| +50 unpaired sessions | 84.1 MB, so ~1.5 MB per unpaired session |

**From dev's Cloud Run metrics:** ~17% of 1 GiB at peak, about 175 MB, with
one paired phone. That is an upper bound, not a per-session figure. On Cloud
Run, `DATA_DIR=/tmp` is an in-memory disk, so the media cache (up to
`MEDIA_MAX_BYTES` = 100 MiB *per session*) counts as memory. On the VM, media
sits on the data disk.

**Not measured yet: a paired session's own steady-state memory, or its peak
during the first history sync.** That needs a real phone, so it is stage 0's
exit criterion. Method: read the container's `memory.current` before
pairing, after pairing, at the end of the initial history sync, and after 24
hours, then do the same for a second phone. Until then, plan around 30–60 MB
per paired session, with history sync as the peak.

| | `e2-small` (2 GB, 0.5 vCPU sustained, bursts to 2) | `e2-medium` (4 GB, 1 vCPU sustained) |
|---|---|---|
| Host: Ubuntu, dockerd/containerd, Ops Agent, Caddy, deploy loop | ~400 MB | ~400 MB |
| gVisor overhead, two sandboxes | ~100 MB | ~100 MB |
| Telegram gateway, a handful of sessions | ~150 MB | ~150 MB |
| Left for WhatsApp sessions | ~1.3 GB, so **~20–40 paired** | ~3.3 GB, so **~55–110 paired** |

CPU is not the limit. Dev peaked at 17% of one vCPU, and `e2-small` holds
50% sustained.

Consequences:

- Set `MAX_SESSIONS` from the memory budget (e.g. 25 on `e2-small`), not 200
  as today. Alert at 80%, as hosted-runtimes.md's Phase 1 planned.
- Media moves from RAM to disk, so it now sizes the data disk:
  `MEDIA_MAX_BYTES` × sessions. 100 MiB × 25 is 2.5 GB. Lower the per-session
  cap rather than grow the disk.
- Resizing to `e2-medium` takes about a minute of downtime
  (`allow_stopping_for_update`). With the store on Cloud SQL, nothing else
  changes.

## 5. Operations

- **Deploys.** Images stay digest-pinned in tfvars and reach the VM through
  instance metadata. A one-minute timer converges the VM, as `ovf-deploy`
  does, so a `tofu apply` lands without SSH. There is no Cloud Build trigger:
  we do not build these images. A changed digest recreates one container.
  WhatsApp: compose stops the old process (`stop_grace_period` long enough
  for it to close its sockets and drop the advisory lock), then starts the
  new one. A deploy costs ~5–15 s plus each session's reconnect (a few
  seconds). WhatsApp's servers hold messages for an offline linked device
  and deliver them on reconnect, and Telegram's `getDifference` does the
  same, so no messages are lost. In-flight MCP calls fail in that window, and
  the API reports them as upstream errors. `LOCK_WAIT` stays set, so a fast
  restart that races the old process waits instead of exiting.
- **OS patching.** unattended-upgrades for security updates, with
  `Automatic-Reboot` at a fixed low-traffic time (e.g. 04:00 Europe/Madrid)
  only when a reboot is needed. That is about a minute down, about monthly.
  `on_host_maintenance = MIGRATE`: E2 live-migrates, so Google's maintenance
  keeps sockets open. Shielded VM, OS Login, SSH through IAP only.
- **Monitoring and alerts.** There are no gateway alerts today, so nothing
  goes silent. That is Overfolder's lesson, but here the risk is starting with
  none. Add:
  - VM CPU > 90%, memory > 85% and disk > 80%, from GCE and Ops Agent metrics.
    These exist on any VM and are safe on the first apply.
  - Container down: an Ops Agent log-based metric on compose's
    restart/exit events. This is also safe on the first apply.
  - A private uptime check of `/healthz` through Service Directory. A public
    uptime check cannot reach a VM with no public IP.
  - Session health: whatsapp-mcp-docker has no `/metrics`. `/healthz` with
    `OPERATOR_KEY` returns `{"connected":n,"unpaired":m}`. A collector job,
    or a log-based metric on `session.disconnected` events, can alert when
    `connected` drops. Any new PromQL policy goes behind an `*_alert_enabled`
    gate, flipped after the metric exists. Overfolder's "fails the first
    apply" lesson applies here.
- **Single zone.** A zone outage is downtime, as it already is for the
  zonal gateway Cloud SQL instance and for a single Cloud Run instance's
  sessions. With the store on Cloud SQL, recovery is `zone = …` and apply: a
  new VM in about 5 minutes, sessions intact. Telegram's files come back from
  that day's snapshot, which snapshots can restore into another zone.

## 6. Scope

| Gateway | Move? | Why |
|---|---|---|
| WhatsApp | Yes | Always on. $53/month on Cloud Run for ~17% of a vCPU. |
| Telegram | Yes, deployed there first | Always on too (live MTProto connections). Nothing to migrate. OVER-13's fork targets this shape, plus a file store (§ Store). |
| overfwd | No | Stateless, `cpu_idle = true`, request-billed, scales to zero: it costs cents. Moving it would add a stateless HTTP service to a host whose point is long-lived sockets. Revisit only if it gets `min_instances ≥ 1`. |

## 7. Migration (WhatsApp, dev first)

The invariant is **never two processes on one session**. The runtime holds
it, not the runbook. whatsapp-mcp-docker takes a Postgres advisory lock for
the whole `DATABASE_URL` at startup, and one per session. A second process
waits (`LOCK_WAIT`) or exits. It never connects. The VM and Cloud Run use
the same database, so whatever order steps happen in, at most one serves.
The lock is a session-level advisory lock, so Postgres drops it when the
holder's connection dies. A killed Cloud Run instance does not leave it
stuck.

1. **VM beside Cloud Run** (`gateway_host = "cloudrun"`). The VM is up, and
   its WhatsApp container is waiting on the lock. Compose's
   `restart: unless-stopped` retries each time `LOCK_WAIT` runs out.
   `/healthz` answers `waiting_for_lock`. Its database egress works, which
   checks the firewall and nftables rules for real.
2. **Switch** (`gateway_host = "vm"`), in one apply:
   - The API gets `_ADDR` and `_CA`, which rolls an API revision.
   - The Cloud Run gateway is **removed**, not scaled to zero. Overfolder
     found that a minimum of 0 keeps an always-on-CPU instance around, and
     that Cloud Run test-boots every new revision even at zero instances.
     Here that test boot would wait on the lock and then fail the apply.
   - Postgres releases the lock when the instance stops. The VM takes it
     within seconds and reconnects every session from the same store.
     Nobody pairs again. Calls get `503 instance_lock_wait` or a connection
     error for under a minute.
3. **Verify:** `ping` on a paired test session reports `paired` and
   `connected`. A message sent to it arrives. The operator API's session
   count matches the one from before the switch.

**Rollback:** `gateway_host = "cloudrun"`, one apply. The VM's container
stops, Cloud Run's gateway is recreated (~1 minute), takes the lock and
resumes from the same store. The API drops `_ADDR`. The same lock
guarantees the reverse direction.

**Prod** has no gateway yet, so prod skips the migration and starts on the VM.

## Staged plan

Each stage is one PR plus one apply, dev before prod. Nothing here is
started until this doc is accepted.

| Stage | What | Exit |
|---|---|---|
| 0 | **Dev VM beside Cloud Run.** `infra/modules/gateway-vm/` modelled on Overfolder's `vm.tf`: Shielded `e2-small`, Ubuntu 24.04 LTS, data disk + daily snapshots, IAP SSH, Ops Agent, Docker Hub through the Artifact Registry mirror, metadata-driven deploy loop, gVisor, per-gateway bridges + nftables, metadata block. WhatsApp container in lock-wait on the shared store. No traffic. | The isolation checks below pass. Paired-session memory is measured on a test phone *on a separate test database*, so dev's lock is not involved. |
| 1 | **API: pinned private address + CA** for platform credentials (`_ADDR`, `_CA`), admitted requests only. Dev API Direct VPC egress + ingress rule. | Tests: dial the pin only when `platform_gate` admits. A tenant URL with the same host resolves normally. The CA is trusted only for that host. Cross-host redirects still strip the headers. |
| 2 | **Dev cutover** (§ Migration). Remove the public DNS record. | One week with no forced re-pair. Alerts fire in a drill (stop the container). |
| 3 | **Telegram on the dev VM**, once OVER-13's fork is ready, with a file store. | Pair, receive, deploy without re-pairing. |
| 4 | **Prod**, directly on the VM: WhatsApp (store on prod's gateway Cloud SQL, created then) and Telegram. Size from stage 0's measurement. | As stage 2. |
| 5 | **Delete the Cloud Run gateway path:** `modules/cloud-run-mcp-gateway`, the `gateway_host` switch, Cloud Run-only runbook text. | — |

Isolation checks for stage 0, run from inside each gateway container: the
metadata server, the other gateway's bridge, the API's private range and
Valkey are all unreachable. WhatsApp can reach only the gateway database,
on 5432. The internet is reachable. `/run/ovs/*.env` of the other gateway is
not visible.

## OVER-10 (Cloud Run IAM)

OVER-10 has two halves:

- **Infra:** `invoker_iam_disabled = false` plus `run.invoker` for the API.
  This applies only to Cloud Run services. Once a gateway moves to the VM it
  is gone. The only gateway it protects is dev's WhatsApp, which stage 2
  moves.
- **API:** a Google ID token in `X-Serverless-Authorization`. On a private
  VM, ingress is already limited to the API's VPC range, which is stronger
  than a token anyone on that path could replay. It would only matter in the
  public fallback, as the token Caddy verifies.

**Recommendation:** if this design is accepted, park OVER-10 (do not merge
partial work into the gateway path). Reopen it only if a gateway stays on
Cloud Run in prod, or if we ship the public fallback past dev. If this design
is rejected, OVER-10 stays worth doing as written.

## Alternatives considered

- **Stay on Cloud Run, smaller.** Always-allocated CPU needs at least 1 vCPU
  with 512 MiB, and `cpu_idle = true` would throttle the live sockets. Each
  gateway therefore costs at least ~$50, whatever it uses.
- **GKE Autopilot.** Its pod minimums and cluster fee cost more than the VM,
  and nothing here needs a scheduler. hosted-runtimes.md Q38 already says to
  adopt Nomad or k8s only as a later driver.
- **The Phase 1 `overslash-node`.** This VM is roughly the node's day-1 host,
  without the node binary: the same GCE, Shielded VM, gVisor and CIDR-egress
  choices. Nothing here blocks Phase 1, and a node could later replace the
  deploy loop on this same VM.
- **Sharing Overfolder's app VM.** That would mix two products' secrets and
  service accounts on one host. Rejected for the same reason D158 keeps the
  gateway database off the API's instance.

## Open questions for the decision

1. Accept the store split: WhatsApp on Cloud SQL, Telegram on disk files?
   The alternative is the cheaper all-on-disk option, which costs a re-pair.
2. Private from stage 2 (needs stage 1's API change), or public with an ID
   token check at Caddy for longer?
3. `e2-small` until stage 0's measurement says otherwise. Or `e2-medium` from
   the start in prod, for history-sync peaks (+$13.5)?

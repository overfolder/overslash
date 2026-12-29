# Gateway VM — dev rollout playbook

The ordered checklist for moving dev's Telegram and WhatsApp gateways from Cloud Run to
the gateway VM. Design: [gateway-vm-hosting.md](../design/gateway-vm-hosting.md).
Reference and on-VM commands: [hosted-gateways.md → Gateway VM](hosted-gateways.md#gateway-vm).
Infra is never auto-applied, so every apply below is a person running
`make tofu-plan ENV=dev && make tofu-apply ENV=dev` from `dev`.

Each step lists its **expected plan**. If the plan shows anything else, stop. Step 0's count
is a read-only plan against dev on 2026-12-29. The later counts come from read-only plans of
each placement taken the same day (before step 0), minus step 0's 12 creates.

| Step | Change | Expected plan | Takes |
|---|---|---|---|
| 0 | merge as is (`gateway_vm.enabled = true`) | 12 add, 0 change, 0 destroy | ~10 min |
| 1 | Telegram `vm_proxy` | 0 add, 1 change (VM metadata), 0 destroy | 5 min + DNS |
| 2 | Telegram DNS → `A gateway_vm_ip` | none (Namecheap) | TTL + ~10 min |
| 3 | Telegram `vm` | 4 add (secret grants), 1 change (VM metadata and tags), 7 destroy (Cloud Run) | ~5 min |
| 4 | WhatsApp: steps 1–3 | 1 change, then 2 add, 1 change, 5 destroy | as above |
| 5 | measure and size | `machine_type` / `MAX_SESSIONS` only | a day |

Gateways are moved one at a time, Telegram first (fewer users, no media).

## Before you start

- [ ] `gcloud auth login` and `gcloud auth application-default login` as an owner of
      `overslash-dev`; `tofu` ≥ 1.11. `gcloud compute ssh … --tunnel-through-iap` works
      for your account (IAP SSH is the only way in).
- [ ] Access to the Namecheap account for `overslash.com`.
- [ ] One **paired** dev instance of each gateway you can test with: a Telegram account
      and a WhatsApp phone that you can send a message to. Note who else has paired dev
      instances. None of them should need to pair again; if one does, that is a failure.
- [ ] The email alert channel receives mail (the disk alert uses it).
- [ ] The subdomain inventory knows the gateway hostnames. Today the daily check fails
      on them: `telegram.mcp.dev` / `whatsapp.mcp.dev … resolves but is not in the
      inventory`, and on an unlisted `*.mcp.dev.overslash.com` wildcard CNAME to
      `ghs.googlehosted.com`. Open a PR to
      [the inventory](../compliance/casa/subdomain-inventory.md) adding:

      ```
      | `whatsapp.mcp.dev.overslash.com` | CNAME | `ghs.googlehosted.com` | tls | GCP `overslash-dev` Cloud Run | Hosted WhatsApp MCP gateway |
      | `telegram.mcp.dev.overslash.com` | CNAME | `ghs.googlehosted.com` | tls | GCP `overslash-dev` Cloud Run | Hosted Telegram MCP gateway |
      ```

      and either delete the wildcard at Namecheap (after checking that the two explicit
      records exist, since the gateways may be resolving through it) or record it as
      accepted, like `*.api.dev`. That PR runs the live check.

## Step 0 — the VM, serving nothing

1. `make tofu-plan ENV=dev`: **12 to add**. They are the VM, its service account, two
   project roles, the mirror reader, the IP, the `-web` and `-iap-ssh` firewalls, the
   data disk, the snapshot policy and its attachment, and the disk alert. Nothing else,
   and no change to the API or the gateways.
2. `make tofu-apply ENV=dev`, then `tofu -chdir=infra output gateway_vm_ip`. Write the
   IP down.
3. Wait about 3 minutes for the first boot, then SSH in:

   ```bash
   gcloud compute ssh overslash-dev-gateways --zone=europe-west1-b \
     --project=overslash-dev --tunnel-through-iap
   test -f /var/lib/ovs-gateways/startup-script.sha && echo booted   # else: sudo journalctl -u google-startup-scripts
   systemctl is-active ovs-firewall docker                       # active active
   systemctl list-timers 'ovs-*'                                 # ovs-deploy (1 min), ovs-docker-prune (Sun 04:00)
   docker info --format '{{json .Runtimes}}' | grep -o runsc      # runsc
   sudo iptables -S OVS-FWD; sudo iptables -S OVS-IN              # the drops
   sudo journalctl -u ovs-deploy -n 20                           # "ovs-deploy: converged", no traceback
   sudo ovs-compose ps                                           # empty: nothing is placed yet
   df -h / /var/lib/ovs-gateways
   ```

4. In Cloud Monitoring, the VM sends `agent.googleapis.com/disk/percent_used`
   (Metrics Explorer, filter on the instance). The alert policy
   `[P1] overslash-dev Gateway VM High Disk Usage` exists.
5. Leave it for a day if you like. It costs ~$16/month and nothing depends on it.

**Go/no-go:** every check above passes. Otherwise fix it, or set
`gateway_vm.enabled = false` and apply (12 to destroy; the snapshots stay).

## Step 1 — Telegram `vm_proxy`

1. In a PR to `dev`, set `placement = "vm_proxy"` on `telegram` in `infra/env/dev.tfvars`.
   Merge it.
2. Plan: **1 to change**, `module.gateway_vm[0].google_compute_instance.vm`, metadata
   only (`ovs-config` gains the telegram site). Apply.
3. Within a minute, on the VM:
   `sudo journalctl -u ovs-deploy -n 20` (`converged`), `sudo ovs-compose ps` (caddy and idtoken-verify up) and
   `sudo ovs-compose logs caddy | grep -i telegram`. Caddy is trying and failing to get
   a certificate. That is expected: DNS still points at Google.
4. Nothing is user-visible yet. The API still reaches Cloud Run directly.

## Step 2 — Telegram DNS

1. At Namecheap, lower the TTL of `telegram.mcp.dev` to 1 min and wait out the old TTL.
2. Replace `telegram.mcp.dev CNAME ghs.googlehosted.com` with
   `telegram.mcp.dev A <gateway_vm_ip>` (TTL 5 min).
3. Once `dig +short telegram.mcp.dev.overslash.com @1.1.1.1` returns the IP, run
   `sudo ovs-compose restart caddy` on the VM and watch `sudo ovs-compose logs -f caddy`
   until it shows `certificate obtained successfully`.
4. Check the edge:

   ```bash
   URL=https://telegram.mcp.dev.overslash.com
   curl -s -o /dev/null -w '%{http_code}\n' -X POST $URL/mcp   # 401 (Caddy: no ID token)
   curl -sI $URL/mcp | grep -i '^via'                          # 1.1 Caddy
   ```

5. Through Overslash, call `pairing_status`, then `list_chats`, on the paired test
   instance. The call goes API → VM → Cloud Run.
6. Update the inventory row in a PR: `telegram.mcp.dev.overslash.com | A |
   <gateway_vm_ip> | tls | GCP overslash-dev gateway VM`. Do it today: the daily check
   fails until the row matches.
7. Wait at least 15 minutes more, so the API's pooled connections to Google's front end
   close and every resolver has the A record.

**Go/no-go:** 401 without a token, `via: Caddy`, and the instance answers through
Overslash. **Rollback:** put the CNAME back. Cloud Run's mapping and certificate are
untouched.

## Step 3 — Telegram `vm`

1. PR: `placement = "vm"` on `telegram`. Merge.
2. Plan:
   - **4 to add**: `google_secret_manager_secret_iam_member.vm[...]` for
     `overslash-dev-telegram-{api-hash,api-id,gateway-db-url,gateway-key}`;
   - **1 to change**: the instance, `ovs-config` and the `overslash-dev-gateway` network
     tag that opens the gateway DB;
   - **7 to destroy**, all `module.cloud_run_mcp_gateway["telegram"]`: the service, the
     domain mapping, the invoker grant and 4 secret grants.

   The API, `whatsapp` and the gateway database do not appear. Apply.
3. On the VM, within 1–2 minutes:

   ```bash
   sudo journalctl -u ovs-deploy -n 30        # rendering environment, converged
   sudo ovs-compose ps                        # telegram Up (healthy)
   sudo ovs-compose logs -f telegram          # lock acquired, sessions started, no lock wait left
   ```

   A secret grant can take a minute to propagate. A first run that fails to read a
   secret is retried by the next run.
4. Same edge checks as step 2. Then, through Overslash on the test instance:
   `pairing_status` is paired **without a new code**, `list_chats` works, a message sent
   to the account shows up, and a message sent from it arrives.
5. Isolation, from inside the gateway's sandbox (the image has Python):

   ```bash
   sudo ovs-compose exec telegram python -c "
   import socket
   for h,p in [('169.254.169.254',80),('10.0.0.1',22),('172.17.0.1',80)]:
       s=socket.socket(); s.settimeout(3)
       try: s.connect((h,p)); print(h,'OPEN  <- bad')
       except Exception as e: print(h,'blocked', type(e).__name__)
   "
   ```

   All three print `blocked`. The DB still works: sessions loaded in step 3.3.
6. Restart test: `sudo ovs-compose restart telegram`. The session reconnects with no
   re-pair. Then `sudo reboot`. After about 2 minutes everything is back
   (`ovs-compose ps`), sessions included.
7. Note memory: `sudo ovs-compose stats --no-stream` and `free -m`.

**Rollback** (→ `vm_proxy`): on the VM run
`sudo systemctl stop ovs-deploy.timer && sudo ovs-compose stop telegram`. Then set
`placement = "vm_proxy"` and apply, which recreates the Cloud Run service; it takes the
store's lock. Then `sudo systemctl start ovs-deploy.timer`.

## Step 4 — WhatsApp

Repeat steps 1–3 for `whatsapp`, a day after Telegram has been fine.

- Step 1 plan: **1 to change**.
- Step 3 plan: **2 to add** (`overslash-dev-whatsapp-{gateway-db-url,gateway-key}`),
  **1 to change**, **5 to destroy** (service, domain mapping, invoker, 2 secret grants).
- The isolation test in 3.5 is Telegram-only. The WhatsApp image may have no Python,
  and the firewall rules are the same per bridge.
- Media now lands on the data disk (`DATA_DIR=/data`). Send and receive an image, then
  `sudo du -sh /var/lib/ovs-gateways/whatsapp`.
- A WhatsApp store must never be restored from a snapshot or an old copy; the design
  doc's Store section says why.

## Step 5 — measure and size

A day after step 4, record in the design doc's Sizing section:

- `sudo ovs-compose stats --no-stream`: memory per gateway, with the number of paired
  sessions on each;
- `free -m` and `uptime` (load) on the VM;
- `df -h /var/lib/ovs-gateways`.

Then:

- If available memory is under ~400 MB, or a gateway is near its `vm_mem_limit`
  (768m), set `gateway_vm.machine_type = "e2-medium"`. The plan shows 1 change, in
  place; the VM stops for about a minute.
- Set WhatsApp's `MAX_SESSIONS` from the measured per-session memory.
- Open the follow-up for CPU and memory alerts (design doc, staged plan stage 3).

## Undo everything

Roll each gateway back to `vm_proxy` (step 3's rollback). Then put its CNAME back and
wait for Cloud Run's certificate (`gcloud beta run domain-mappings describe --domain
<host> --region europe-west1`). Then set `placement = "cloudrun"` and apply. Once
every gateway is `cloudrun`, set `gateway_vm.enabled = false` and apply. The VM, disk
and IP go; the data disk's snapshots stay.

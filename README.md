# Agent

Self-hosted node agent for Linux VPS. Each core exposes **its own** resource model.

| Core | Resources | Capabilities |
|------|-----------|--------------|
| `xray` | inbounds + clients | inbounds, protocol_switch, traffic, online, ip_logs, backup, x25519, outbounds, rules, source_ip_block, config_file |
| `wireguard` | interfaces + peers | peers, traffic, online, ip_logs, backup_restore |
| `amnezia` | interfaces + peers + obfuscation | same as WG + `amnezia_obfuscation` |

WireGuard/Amnezia do **not** expose Xray-style `/inbounds` or `/clients` routes.

Repo: https://github.com/LordDeveloper/agent (private)

---

## Install (VPS / Linux)

پشتیبانی‌شده:

| Asset | توزیع‌ها | معماری |
|-------|----------|--------|
| `agent-linux-gnu-amd64` | Debian / Ubuntu / RHEL / CentOS / Fedora (glibc) | amd64 |
| `agent-linux-gnu-arm64` | Debian / Ubuntu / RHEL / CentOS / Fedora (glibc) | arm64 |
| `agent-linux-musl-amd64` | Alpine (musl) | amd64 |
| `agent-linux-musl-arm64` | Alpine (musl) | arm64 |
| `agent-linux-amd64` | alias → gnu-amd64 | amd64 |
| `agent-linux-arm64` | alias → gnu-arm64 | arm64 |

`get-agent.sh` و `agent update` به‌صورت خودکار `arch` + `libc` را تشخیص می‌دهند.

ریپو خصوصی است؛ اول یک GitHub Token بسازید:

- **Classic PAT** با scopeی `repo`، یا
- **Fine-grained PAT** روی همین ریپو با permission: **Contents = Read-only**

### نصب سریع (پیشنهادی)

```bash
export GITHUB_TOKEN=ghp_xxxxxxxx

curl -fsSL -H "Authorization: Bearer ${GITHUB_TOKEN}" \
  "https://raw.githubusercontent.com/LordDeveloper/agent/main/scripts/get-agent.sh" \
  | sudo -E bash -s -- --with xray,wireguard --open-firewall
```

فقط Xray:

```bash
export GITHUB_TOKEN=ghp_xxxxxxxx

curl -fsSL -H "Authorization: Bearer ${GITHUB_TOKEN}" \
  "https://raw.githubusercontent.com/LordDeveloper/agent/main/scripts/get-agent.sh" \
  | sudo -E bash -s -- --with xray
```

هر سه core:

```bash
export GITHUB_TOKEN=ghp_xxxxxxxx

curl -fsSL -H "Authorization: Bearer ${GITHUB_TOKEN}" \
  "https://raw.githubusercontent.com/LordDeveloper/agent/main/scripts/get-agent.sh" \
  | sudo -E bash -s -- --with xray,wireguard,amnezia --open-firewall
```

اجبار asset مشخص (مثلاً Alpine amd64):

```bash
sudo -E bash /tmp/get-agent.sh --asset agent-linux-musl-amd64 --with xray
```

### نصب از asset ریلیز

```bash
export GITHUB_TOKEN=ghp_xxxxxxxx

curl -fsSL -H "Authorization: Bearer ${GITHUB_TOKEN}" \
  -o /tmp/get-agent.sh \
  "https://github.com/LordDeveloper/agent/releases/latest/download/get-agent.sh"

chmod +x /tmp/get-agent.sh
sudo -E bash /tmp/get-agent.sh --with xray,wireguard --open-firewall
```

نسخه مشخص:

```bash
sudo -E bash /tmp/get-agent.sh --tag v0.2.0 --with xray
```

### بعد از نصب

```bash
sudo systemctl status agent

TOKEN=$(grep '^AUTH_TOKEN=' /etc/agent/.env | cut -d= -f2-)
curl -s -H "Authorization: Bearer ${TOKEN}" http://127.0.0.1:8443/health

/opt/agent/bin/agent version
/opt/agent/bin/agent status
/opt/agent/bin/agent core list
```

مسیرها:

| Item | Path |
|------|------|
| Binary | `/opt/agent/bin/agent` |
| Env | `/etc/agent/.env` |
| Data | `/var/lib/agent` |
| Service | `agent.service` |

`get-agent.sh` در صورت نبودن `.env`، `GITHUB_TOKEN` را هم داخل `/etc/agent/.env` می‌نویسد تا `agent update` بعدی کار کند.

### آپدیت

```bash
sudo agent update --check
sudo agent update
sudo agent update --force
```

### حذف سرویس (داده و `.env` می‌مانند)

```bash
curl -fsSL -H "Authorization: Bearer ${GITHUB_TOKEN}" \
  "https://raw.githubusercontent.com/LordDeveloper/agent/main/uninstall.sh" \
  -o /tmp/uninstall.sh
sudo bash /tmp/uninstall.sh
# یا اگر سورس/پکیج لوکال دارید:
# sudo bash install.sh --uninstall
```

---

## Bot connection (`core_meta`)

```json
{
  "api_scheme": "http",
  "api_port": 8443,
  "api_base": "/api/v1",
  "agent_core": "xray"
}
```

`agent_core`: `xray` | `wireguard` | `amnezia`.  
NetinjaBot `NodeApi` maps bot manager calls to the correct agent paths (for WG: `interfaces`/`peers`).

## Xray provision (format / clients / routing)

Requires customized Xray HTTP API **v1.0.2+** (`LordDeveloper/xray`). Agent never sends thousands of clients in a format update.

Recommended three-step flow (panel / bot):

1. **Format** — `PUT /api/v1/cores/xray/inbounds/{id}` or `POST .../refresh` with `preserve_clients=true` (default). Clients are omitted; Xray keeps them.
2. **Users** — `POST .../inbounds/{id}/clients/batch` with `mode=upsert|add|edit|update`, chunks of **100–200** (hard max **200** → HTTP **413**). Partial success: `succeeded` / `failed` / `errors[]`.
3. **Routing** — `PUT /api/v1/cores/xray/routing/rules` once (Agent → Xray `POST /api/rules/replace`). Do not loop remove+add.

`XRAY_TIMEOUT` defaults to **45s** per Xray HTTP call (keep each step under reverse-proxy 60s limits).

## Flat `.env`

```env
LISTEN=0.0.0.0:8443
AUTH_TOKEN=...
ENABLED_CORES=xray,wireguard
DATA_DIR=/var/lib/agent
LOG_FILE=/var/lib/agent/agent.log
LOG_LEVEL=INFO
XRAY_API_BASE=http://127.0.0.1:8080
XRAY_BINARY=/usr/local/bin/xray
XRAY_TIMEOUT=45
WIREGUARD_CONFIG_DIR=/etc/wireguard
AMNEZIA_CONFIG_DIR=/etc/amneziawg
AGENT_GITHUB_REPO=LordDeveloper/agent
AGENT_GITHUB_ASSET=agent-linux-amd64
GITHUB_TOKEN=ghp_xxxxxxxx
```

درخواست‌های HTTP، خطاهای auth و exceptionهای مدیریت‌نشده داخل `agent.log` (پیش‌فرض: `$DATA_DIR/agent.log`) نوشته می‌شوند.

## Dev / test locally

```bash
git clone https://github.com/LordDeveloper/agent.git
cd agent

python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env.dev
make test
make smoke
make dev
```

---

## Build binary (optional)

### یک تارگت

```bash
./scripts/build.sh                      # gnu/amd64
./scripts/build.sh --arch arm64         # gnu/arm64
./scripts/build.sh --libc musl --arch amd64
```

### همه تارگت‌ها (gnu/musl × amd64/arm64)

```bash
make build-all
# یا
./scripts/build.sh --all
```

نیاز به Docker Buildx + QEMU دارد (روی Docker Desktop معمولاً آماده است).

کپی به سرور و نصب لوکال:

```bash
scp dist/agent install.sh systemd/agent.service root@YOUR_VPS:/tmp/
ssh root@YOUR_VPS
mkdir -p /tmp/agent-pack/dist /tmp/agent-pack/systemd
mv /tmp/agent /tmp/agent-pack/dist/agent
mv /tmp/install.sh /tmp/agent-pack/install.sh
mv /tmp/agent.service /tmp/agent-pack/systemd/agent.service
cd /tmp/agent-pack
sudo bash install.sh --with xray,wireguard --open-firewall
```

### GitHub Actions release

```bash
git tag v0.2.0
git push origin v0.2.0
```

پس از سبز شدن workflow، ریلیز شامل `agent-linux-amd64` و `get-agent.sh` است.

---

## Example WG paths

```
GET/POST   /api/v1/cores/wireguard/interfaces
GET/PUT/DELETE /api/v1/cores/wireguard/interfaces/{id}
POST/PUT/DELETE /api/v1/cores/wireguard/interfaces/{id}/peers[/{peer}]
GET /api/v1/cores/wireguard/peers/{email}/ips
```

Stats (`/stats/snapshot`) still use a shared billing DTO (`inbounds[].clients[]`) so the bot can read counters the same way for every core.

## Client CRUD performance

Version 0.4.307 removes per-client SELECTs from parent updates across WireGuard,
AmneziaWG, L2TP and OpenVPN, batches Xray quota writes and alias cleanup, and
keeps the Xray quota cache current after successful writes. See
[benchmarks and diagnosis](docs/client-crud-performance.md) for reproducible
measurements and production latency troubleshooting.

Version 0.4.308 fixes task-file feedback that repeatedly reapplied routing and
bandwidth work, adds traffic-sampling backpressure, and reduces redundant idle
and health probes. See [worker CPU fixes](docs/idle-cpu-performance.md) for the
reproduction, validation, and limits of the IPsec diagnosis.

Version 0.4.309 keeps essential client data/configuration in the request and runs
L2TP/OpenVPN policy routing through the persistent worker, alongside WG/AWG.
See [foreground data and background routing](docs/foreground-background-crud.md)
for response status, polling, recovery, and validation details.

Version 0.4.310 removes Xray stats preflights and full-user enumeration from
normal client CRUD, uses targeted alias cleanup, and avoids repeated timed-out
removes. See [Xray CRUD latency](docs/xray-crud-latency.md) for reproduction,
validation, and remaining native-core latency limits.


### SOCKS5 UDP exits for peer cores

`POST /network/proxy-egress` prepares a private source-routed TUN exit for
WireGuard, Amnezia, OpenVPN and L2TP. It accepts `type: socks5_udp`, `tag`,
`host`, `port`, and optional SOCKS5 `username`/`password`. Preparation verifies
UDP ASSOCIATE with a DNS round trip before exposing the interface to the panel.
The returned `np...` interface is assigned using existing peer source policies.
Xray continues to use the original SOCKS outbound directly.

The first setup installs pinned sing-box 1.14.13 from its official GitHub release
and checks the archive's pinned SHA-256 digest. Linux amd64/arm64, root,
`/dev/net/tun`, systemd, and outbound HTTPS to GitHub are required. No host default
route is installed: only selected peers use the proxy. The shared
`agent-proxy-egress.service` restarts on failure and stops with the Agent.
Configuration/credentials are private (0700 directory, 0600 files). API token
scopes own separate bridge identities. `DELETE /network/proxy-egress/{tag}`
removes only the caller's bridge and cleans its saved credentials.

Peer proxy tables contain a device-independent blackhole fallback, preventing
a missing TUN from falling through to the host main table. This integration
uses the existing IPv4 peer source-routing support. Other protocol/IPv6 behavior
must not be inferred from a SOCKS5 UDP label. The panel refuses activation when
the upstream UDP test, native config check, or interface readiness check fails.


Proxy bridge tuning uses the mixed TUN stack (system TCP, gVisor UDP) rather
than routing TCP through gVisor too. MTU remains a conservative 1280; the
existing peer-egress MSS clamp follows path MTU. No global sysctl, forced BBR,
TCP-over-UDP encapsulation, or duplicate MSS firewall rules are installed.
Saving/resyncing an existing bridge compares the generated configuration as
well as its credentials, so stack changes are applied once after an upgrade;
unchanged configurations do not restart the shared proxy process.

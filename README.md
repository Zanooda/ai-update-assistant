# Update Assistant

A self-hosted fleet management, vulnerability intelligence, and AI-driven remediation platform for **Linux SSH hosts**, **Docker/Compose hosts**, and **Kubernetes/Helm clusters** — with native multi-hop SSH jumphost tunneling, bundled **OSV.dev + Trivy + CISA KEV + EPSS** scanning, opt-in snapshots/backups, and an interactive **Telegram bot**.

---

## Key Features

### 1. Multi-Platform Infrastructure Connectors
- **Linux Hosts (SSH)**: Auto-detects Debian/Ubuntu (`apt`/`dpkg` with source-package mapping and obsolete/leftover package tagging), RHEL/Rocky/Alma/SUSE (`dnf`/`yum`/`rpm`/`zypper`), Alpine (`apk`), and Arch (`pacman`). Detects `reboot-required` flags, services holding outdated libraries in memory, systemd units, ZFS/Btrfs readiness, and app-level lockfiles (`package-lock.json`, `poetry.lock`, `requirements.txt`, `go.mod`, `Cargo.lock`, `composer.lock`). Also inventories host running processes, flags package-managed processes as running, and records unmanaged software (binaries, scripts, JARs) launched outside the package manager while excluding processes inside Docker containers.
- **Docker / Compose Hosts (SSH)**: Inventories Docker Engine, running containers, exact image tags/digests, Compose projects, and volumes.
- **Kubernetes & Helm Clusters**: Inventories cluster nodes, Helm releases (chart version, app version, revision, and upstream chart/registry semver update checks), and manual workloads (`Deployment`, `StatefulSet`, `DaemonSet`, `CronJob`). Supports `direct` kubeconfig, `ssh_tunnel` (automatic TCP port forwarding over SSH), and `ssh_bastion_cli`.
- **Multi-Hop SSH Jumphosts (ProxyJump)**: Reusable encrypted SSH bastion credentials chained up to 5 hops (supports reusing the same credential across bastion and target) via native `asyncssh` tunneling.
- **Bulk Import & Health Probes**: Import hosts directly from `~/.ssh/config` (auto-matching `ProxyJump` bastions) or Ansible YAML/INI inventories, and attach per-target HTTP or shell health probes validated after upgrades.

### 2. Hybrid CVE Scanning (OSV.dev + Trivy + CISA KEV + EPSS)
- **OSV.dev Batch API**: Release-exact matching for OS packages and language lockfiles with local SQLite/Postgres TTL caching, CVSS v3.0/v3.1 scoring, and Ubuntu/Debian advisory enrichment.
- **Bundled Trivy Server (`http://trivy:4954`)**: Always deployed and preconfigured out of the box in Docker Compose. Scans Kubernetes and Docker container images in parallel (12 concurrent workers with 12h result caching and 1h negative caching for unreachable private images).
- **Exploitability Enrichment**: Automatically enriches findings with **CISA Known Exploited Vulnerabilities (KEV)** badges and **FIRST.org EPSS** exploit probability scores, defaulting to **Fixable only** with clear `No fix available` indicators.
- **Periodic Fleet Scheduler**: Configurable automated inventory & CVE scan sweeps (hourly by default).

### 3. AI Upgrade, Remediation & Auto-Patch Engine
- **OpenAI-Compatible AI**: Works with OpenAI, LiteLLM, vLLM, Ollama, OpenRouter, or any OpenAI-compatible API (configurable in **Settings**).
- **Flexible Autonomy Modes**:
  - `plan_approval` *(default)* — Generates a structured upgrade plan, pauses once for your approval (Web UI or Telegram), and then executes all non-blocked commands automatically with unlimited steps. The AI calls `ask_user` whenever operator input is genuinely needed.
  - `autonomous` — Runs end-to-end without pausing for plan approval.
  - `interactive` — Step-by-step approval before each command.
  - Hard-blocked catastrophic guardrails (`rm -rf /`, `mkfs`, raw `/dev/sd*` writes, fork bombs) are enforced in every mode.
- **Filter-Aware Remediation & Rolling Waves**: Filtering CVEs by severity, KEV, fixability, target, or search term in either the Target View or Fleet CVE Explorer directly scopes the **AI Remediate** action (launching a single job or a sequential 1-host-at-a-time rolling wave across multiple targets).
- **Per-Target Auto-Remediation Policies**: Optionally enable automatic remediation per target after scans with configurable execution policy (`plan_approval` / `autonomous` / `interactive`), minimum fixable severity (`CRITICAL`–`ALL`), KEV-only filter, optional backup requirement, standing instructions, active-job deduplication, and 6h retry cooldown.
- **Live Streaming, Resume & Diffs**: Real-time WebSocket terminal output, live operator chat steering, 1-click **Resume** for failed/interrupted jobs, and before/after package, resolved-CVE, and config-file diffs.
- **Opt-In Pre-Upgrade Snapshots & Backups**: Off by default; enable per job or policy for ZFS/Btrfs/tarball/PostgreSQL host snapshots, Docker Compose config/digest pinning, Kubernetes manifest/Helm revision/Velero backups, and **Proxmox VE** / **Hetzner Cloud** VM snapshots with 1-click rollback.

### 4. Notifications (Telegram & Mattermost)
- **Telegram bot** connects via long-polling (no public inbound webhook required), with interactive commands and inline approval buttons.
- **Mattermost** sends CVE and upgrade job notifications through an incoming webhook or a bot account (channel ID + bot token).
- Clean HTML notification cards with collapsible `<blockquote expandable>` upgrade plans and summaries, in-place inline button updates, and swipe-reply routing directly into active AI upgrade chats.
- **Delta-only actionable CVE alerts**: Only notifies when *new* fixable urgent CVEs appear (never spams repeats on every sweep), with 1-tap `🔧 Fix <target>`, `🌊 Roll Fix All`, `✅ Acknowledge`, and `🔕 Mute CVE Alerts` buttons.
- Interactive commands: `/status`, `/targets`, `/cves`, `/jobs`, `/sweep`, `/resume <job_id>`.

### 5. Security
- Local admin authentication (**Argon2id** password hashing + signed **JWT**).
- **AES-256-GCM** encrypted credential vault with HKDF-SHA256 key derivation and AAD binding — secrets are never returned in API responses after creation.

---

## Quick Start (Docker Compose)

Docker Compose deploys **Frontend**, **Backend** (with bundled `kubectl`, `helm`, and `trivy` CLI), and the **Trivy Server** sidecar preconfigured at `http://trivy:4954`.

```bash
cp .env.example .env
# Edit .env and set strong VAULT_MASTER_KEY and JWT_SECRET values:
#   openssl rand -base64 48

docker compose up --build -d
```

1. Open **http://localhost:8080** and create the initial admin account.
2. Go to **Settings** to configure your OpenAI-compatible AI endpoint (and optionally Telegram or Mattermost notifications).
3. Add SSH / Kubeconfig / Hypervisor credentials in **Credentials**, add or import hosts in **Systems**, and run **Inventory → Scan CVEs**.

> **Note:** On the first start, the `trivy` container downloads the Trivy vulnerability database (~60 MB) into the persistent `trivy_cache` Docker volume.

---

## Configuration (`.env`)

| Variable | Default | Description |
|---|---|---|
| `VAULT_MASTER_KEY` | *(required in prod)* | Master secret for AES-256-GCM credential vault encryption |
| `JWT_SECRET` | *(required in prod)* | Secret key for signing auth JWT tokens |
| `WEB_PORT` | `8080` | Host port exposed by the Nginx frontend |
| `DOCKER_DATABASE_URL` | `sqlite+aiosqlite:////data/update_assistant.db` | Database URL inside Docker (set to `postgresql+asyncpg://...` for PostgreSQL) |
| `DATABASE_URL` | `sqlite+aiosqlite:///./data/update_assistant.db` | Database URL for local non-Docker development |
| `TRIVY_SERVER_URL` | `http://trivy:4954` | Trivy server endpoint (preconfigured to bundled sidecar) |
| `AI_BASE_URL` | `https://api.openai.com/v1` | Default OpenAI-compatible inference base URL |
| `AI_API_KEY` | *(empty)* | Default AI API key (can also be stored in UI Settings) |
| `AI_MODEL` | `gpt-4o` | Default LLM model ID |

---

## Local Development

### Backend (Python 3.12+ / `uv`)
```bash
cd backend
uv sync --extra dev
uv run uvicorn app.main:app --reload --port 8000
```

### Frontend (Node 22+ / `pnpm`)
```bash
cd frontend
pnpm install
pnpm run dev
```

Open **http://localhost:5173** (Vite automatically proxies `/api` and `/ws` to `http://127.0.0.1:8000`).

---

## Running Tests

```bash
# Backend unit & integration tests (vault, multi-hop AsyncSSH jumphosts, connectors, scanners, AI agent, Telegram bot)
cd backend && uv run pytest -v

# Frontend TypeScript check, production build, and Vitest suite
cd frontend && pnpm run build && pnpm test -- --run
```

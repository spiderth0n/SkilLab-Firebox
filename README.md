# SkilLab-Firebox

> **V2 documentation** for branch `SkilLab-Firebox-V2`. Stable core is `main`; V2 changes reach it only through pull requests. See [SkilLab branches](https://github.com/spiderth0n/SkilLab/blob/SkilLabV2/docs/BRANCHES.md) and [installation on every OS](https://github.com/spiderth0n/SkilLab/blob/SkilLabV2/docs/INSTALL.md).

I made Firebox SkilLab's VM sandbox module, on top of pyro. When SkilLab-Router runs a skill with `runtime: firebox`, I had Firebox boot a fresh
Firecracker microVM for that one execution, scan the skill with MalSkill **inside the VM**, let the guest reach the
model only through a host-side secret proxy, and destroy the VM when the session ends, even on error.

Firebox is an adaptation of [danievanzyl/pyro](https://github.com/danievanzyl/pyro) (MIT, © 2026 Danie van Zyl),
which I imported with its full git history from upstream commit
[`f95ce4d`](https://github.com/danievanzyl/pyro/commit/f95ce4db6568683a9e9b3db0aeccb0e002d75361). pyro's server, guest agent and
Python SDK (`sdk/python`, package `pyro_sdk`) I kept intact; I put the SkilLab layer in `skillab/`
(package `skillab_firebox`) and in a small adapter in SkilLab-Router. See [UPSTREAM.md](UPSTREAM.md).

## Architecture

```mermaid
flowchart LR
    subgraph Host["KVM host"]
        R["SkilLab-Router<br/>runtime: firebox"] --> FR["FireboxRuntime<br/>(skillab_firebox)"]
        FR -- "pyro_sdk: create / exec / files / DELETE" --> PS["pyro-server"]
        FR --> SP["Secret proxy<br/>holds provider keys"]
        SP -- "keyed call (key added on host)" --> LLM[("Model provider")]
    end
    subgraph VM["Firebox microVM (own kernel, one per skill execution)"]
        AG["pyro-agent (PID 1)"] --> MS["MalSkill<br/>skillab-malskill scan --json"]
        AG --> GC["guest request<br/>wget → proxy, session token only"]
    end
    PS -- "vsock" --> AG
    GC -- "fcbr0 → host:8787 only" --> SP
    FR -. "session end / error / cancel" .-> TD["Teardown: revoke token,<br/>DELETE VM, verify gone"]
    TD -.-> PS
```

One skill execution, step by step (`skillab_firebox.router_backend.FireboxRuntime.complete`):

1. **Boot.** `pyro.sandbox.create(image, ttl)` starts a new microVM. One VM per execution, never reused.
2. **Skill in.** The skill's instructions (the Router's system message, which carries SKILL.md) are written into
   the guest at `/firebox/skill/`.
3. **MalSkill in the guest.** The guest runs `skillab-malskill scan --json /firebox/skill`. A `malicious` verdict
   (or `suspicious`, with `FIREBOX_BLOCK_ON=suspicious`) stops the run with `FireboxBlocked`; the model is never
   called. See *MalSkill in the guest* below.
4. **Model call through the secret proxy.** The guest POSTs the request to the host proxy with a random per-session
   token. The proxy makes the provider call on the host, where the key lives, and answers the guest. The guest's
   reply is read back and returned to the Router.
5. **Teardown.** On normal exit, any exception, or cancellation: revoke the proxy token, `DELETE` the VM (retried),
   then confirm it is gone. If it can't be confirmed, the run fails loudly, and pyro's TTL reaper removes the VM
   within `FIREBOX_TTL` seconds (default 300).

### Secrets stay on the host

I made sure the guest never receives a provider key, the pyro API key, or any other secret. I gave it two values: the proxy URL
and a per-session token (`fbx_…`) that is revoked at teardown. The proxy (`skillab_firebox.proxy.SecretProxy`):

- `POST /v1/complete`: runs the model call on the host and returns the text.
- `/forward/<alias>/…`: forwards to an allowlisted upstream and adds that upstream's secret headers on the host.
  Aliases must be granted per session. Guest-sent `Authorization`, cookie and API-key headers are dropped.
- Anything else, or a missing or expired token, is refused. Secret values are redacted from anything returned to
  the guest. Tests assert that no secret appears in any file, command or environment sent into a guest.

### Egress

- **Secure default: lockdown on.** I made lockdown the default because pyro lets guests reach the internet (see *pyro as-is* below). Before it boots a VM, Firebox checks that the host has the egress lockdown
  below in place, and refuses to start (`FireboxError`, no VM created) if guest egress is not denied or the
  firewall cannot be read. Set `FIREBOX_LOCKDOWN=off` only to opt out deliberately; that is not for production.
  `FIREBOX_BRIDGE` (default `fcbr0`) and `FIREBOX_LOCKDOWN_PORT` (default `8787`, the proxy port allowed by the
  lockdown script) tell the check which rules to look for. Reading iptables can need root, so the process running
  Firebox needs permission to run `iptables` (the check also tries `sudo -n iptables`).
- **pyro as-is.** Each guest gets a tap device on bridge `fcbr0`, with bridge-port isolation, so guests can't talk
  to each other, only to the host gateway `172.16.0.1`. `pyro setup` and `deploy/setup-bridge.sh` add NAT, so
  **guests can reach the internet by default.** pyro also ships a per-sandbox deny-all iptables policy
  (`internal/sandbox/network.go`), but upstream doesn't wire it into sandbox creation. Firebox keeps all of this
  unchanged, but with the default above its open egress is never used unless the lockdown is applied.
- **Firebox lockdown.** `sudo PORT=8787 scripts/firebox-egress.sh` makes egress deny-by-default for every guest on
  the bridge. Nothing is forwarded, and the only host port a guest can reach is the secret proxy. pyro's control
  channel is vsock, so exec and file calls keep working. `--undo` removes it. CI applies it and checks from inside
  a real VM that the internet is blocked while the proxy still answers.

### MalSkill in the guest

I made Firebox call MalSkill through one interface, the SkilLab-MalSkill CLI contract
`skillab-malskill scan --json <dir>`. That command prints `{"reports":[{skill, path, score, verdict, reason}], "summary":{…}}`
and exits 1 on a malicious verdict.

- **Real scanner.** Bake it into the guest image so it runs with egress denied, for example a pyro image built from
  a Dockerfile that runs `pip install git+https://github.com/spiderth0n/SkilLab-MalSkill` on top of pyro's
  `python` image. Then set `FIREBOX_IMAGE` to that image. If `skillab-malskill` (or `malskill`) is on the
  guest's PATH, Firebox uses it.
- **No stub fallback in production.** I removed the stub fallback outside tests, so a missing scanner stops the run instead of quietly using a weaker check. By default (`FIREBOX_MALSKILL=require`), if the image has no real scanner the
  scan fails and the run stops; Firebox never substitutes a weaker scanner. The old `auto` mode, which uploaded the
  stub when the image had none, now behaves like `require`.
- **Test-only stub.** `FIREBOX_MALSKILL=stub` uploads `skillab/src/skillab_firebox/guest/skillab-malskill-stub.sh`,
  a small POSIX-sh scanner with the same contract and a handful of grep rules. Use it only in tests. Results record
  which scanner ran (`"scanner": "skillab-malskill"` or `"firebox-stub"`).
- **Modes.** `FIREBOX_MALSKILL` is `require` (default; fail if the image has no real scanner), `stub` (test-only)
  or `off`.

### Secure defaults

| Setting | Default | Effect |
|---|---|---|
| Egress lockdown (`FIREBOX_LOCKDOWN`) | `on` | A VM boots only if the host denies guest egress (only the secret proxy port is reachable). Otherwise Firebox refuses to start. |
| MalSkill mode (`FIREBOX_MALSKILL`) | `require` | Only the real `skillab-malskill` in the guest image is used; no fallback to the stub. |
| Block threshold (`FIREBOX_BLOCK_ON`) | `malicious` | A malicious verdict stops the run before the model is called. |
| Secrets | host only | Provider keys never enter the guest; it gets only a per-session proxy token. |


## Using it from SkilLab-Router

```bash
pip install "skillab-router[firebox] @ git+https://github.com/spiderth0n/SkilLab-Router@SkilLab-Router-V2"
export FIREBOX_PYRO_URL=http://127.0.0.1:8080 FIREBOX_PYRO_API_KEY=pk_...   # host-side only
skillab-router route --runtime firebox "summarise these notes"
```

That extra still resolves the Firebox packages from this repo's default `main` branch. For Firebox V2, install the local packages from a `SkilLab-Firebox-V2` checkout with `pip install --force-reinstall --no-deps -e sdk/python -e skillab` after the command above. See the [installation guide](https://github.com/spiderth0n/SkilLab/blob/SkilLabV2/docs/INSTALL.md#install-a-single-component).

A skill can also opt in with `runtime: firebox` in its skill.yaml. The default runtime is unchanged (in-process).
`firebox` is independent of the Router's `firecracker` runtime (SkilLab-Firecracker); both can be installed.

| Variable | Default | Meaning |
|---|---|---|
| `FIREBOX_PYRO_URL` / `PYRO_BASE_URL` | `http://localhost:8080` | pyro-server |
| `FIREBOX_PYRO_API_KEY` / `PYRO_API_KEY` | — | pyro API key (host only) |
| `FIREBOX_IMAGE` | `minimal` | guest image |
| `FIREBOX_TTL` | `300` | VM TTL in seconds (reaper backstop) |
| `FIREBOX_PROXY_BIND` / `FIREBOX_PROXY_PORT` | `172.16.0.1` / random | secret proxy listen address (use a fixed port with the egress lockdown) |
| `FIREBOX_MALSKILL` | `require` | `require`, `stub` (test-only) or `off`; `auto` behaves as `require` |
| `FIREBOX_LOCKDOWN` | `on` | refuse to boot a VM unless guest egress is denied on the host |
| `FIREBOX_BRIDGE` / `FIREBOX_LOCKDOWN_PORT` | `fcbr0` / `8787` | bridge and proxy port checked for the lockdown |
| `FIREBOX_BLOCK_ON` | `malicious` | verdict that blocks a run |

## Tests and CI

- `cd skillab && pytest`: Firebox unit tests on a fake pyro backend (`skillab_firebox.testing.FakePyro`). Guest
  commands really run, under `sh` in a temp directory, and the proxy is real. These cover teardown on success, on
  exception, on cancellation and on failed DELETE; secrets never entering the guest; MalSkill running in the guest
  (test-only stub and real scanner), the secure defaults (no stub fallback, refuse to boot without lockdown); and blocking.
- pyro's own Go and Python SDK tests run unchanged.
- **`kvm-e2e` CI job.** On GitHub's `ubuntu-latest` runner it exposes `/dev/kvm` with a udev rule, installs
  Firecracker, builds pyro's kernel and minimal image, and starts pyro-server. It then runs pyro's live SDK
  integration tests and Firebox's `-m kvm` tests on **real microVMs**: boot, exec and destroy; the Router runtime
  end to end (MalSkill in the VM, proxy call, blocked malicious skill); the egress lockdown; and a final check that
  no VM is left.

- **V2 isolation verification:** [`skillab/tests/test_isolation_verification.py`](skillab/tests/test_isolation_verification.py) checks egress lockdown (including a Linux network-namespace proof), the secret proxy, filesystem confinement, resource limits and guaranteed teardown.

The SkilLab additions are MIT, like pyro. No packages are published from this repo.

---

# Upstream pyro documentation

## Features

- **Fast** — sub-second sandbox creation with snapshot pools
- **Isolated** — each sandbox is a Firecracker microVM with its own kernel
- **Simple API** — REST + WebSocket + SSE for sandbox lifecycle
- **Multi-image** — default, minimal, ubuntu, python, node base images
- **SDKs** — Python and TypeScript clients
- **Dashboard** — built-in SvelteKit UI for fleet management
- **Observability** — OpenTelemetry metrics, Prometheus endpoint, audit log

## Quickstart

### Python

```bash
pip install pyrovm-sdk
```

```python
import asyncio
from pyro_sdk import Pyro

async def main():
    pyro = Pyro(api_key="pk_...", base_url="http://localhost:8080")

    async with await pyro.sandbox.create(image="python") as sb:
        result = await sb.run("print('Hello from Pyro!')")
        print(result.stdout)

asyncio.run(main())
```

### TypeScript

```bash
npm install @pyrovm/sdk
```

```typescript
import { Pyro } from '@pyrovm/sdk'

const pyro = new Pyro({ apiKey: 'pk_...', baseUrl: 'http://localhost:8080' })
const sandbox = await pyro.sandbox.create({ image: 'python', timeout: 300 })
const result = await sandbox.run('print("Hello from Pyro!")')
console.log(result.stdout)
await sandbox.stop()
```

### CLI

```bash
export PYRO_API_KEY=pk_...
pyro sandbox create --image python --ttl 300
pyro sandbox exec <id> python3 -c "print('hello')"
pyro sandbox kill <id>
```

## pyro architecture

```
┌─────────────┐     ┌──────────────┐     ┌─────────────────┐
│  SDK / CLI  │────▶│  pyro-server │────▶│  Firecracker VM │
│             │ HTTP│  (REST API)  │vsock│  (pyro-agent)   │
└─────────────┘     └──────────────┘     └─────────────────┘
                           │
                    ┌──────┴──────┐
                    │   SQLite    │
                    │  (state DB) │
                    └─────────────┘
```

- **pyro-server** — HTTP API server managing VM lifecycle, auth, quotas, and file operations
- **pyro-agent** — runs as PID 1 inside each VM, handles exec/file commands over vsock
- **pyro** — CLI for host setup, image building, and sandbox operations

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/sandboxes` | Create sandbox |
| `GET` | `/api/sandboxes` | List sandboxes |
| `GET` | `/api/sandboxes/{id}` | Get sandbox |
| `DELETE` | `/api/sandboxes/{id}` | Destroy sandbox |
| `POST` | `/api/sandboxes/{id}/exec` | Execute command |
| `PUT` | `/api/sandboxes/{id}/files/*` | Write file |
| `GET` | `/api/sandboxes/{id}/files/*` | Read file |
| `GET` | `/api/sandboxes/{id}/ws` | WebSocket streaming exec |
| `GET` | `/api/images` | List images |
| `POST` | `/api/images` | Create image from Dockerfile |
| `GET` | `/api/events` | SSE event stream |
| `GET` | `/api/health` | Health check |

## Self-hosting

Requires a Linux host with KVM support.

```bash
# One-command setup (kernel, images, bridge, systemd)
sudo pyro setup

# Create an API key
pyro create-key my-key

# Start the server
systemctl start pyro
```

### Build from source

```bash
make build          # build all binaries
make build-linux    # cross-compile for Linux
make deploy         # build + SCP to remote host
```

## Images

| Image | Size | Includes |
|-------|------|----------|
| `minimal` | 50 MB | Alpine base, busybox |
| `default` | 50 MB | Alpine + common tools |
| `ubuntu` | ~512 MB | Ubuntu 24.04 + git, curl, python3 |
| `python` | ~512 MB | Python 3.12 + pip, requests, httpx |
| `node` | ~512 MB | Node.js 22 + npm, corepack |

Build custom images from Dockerfiles:

```bash
pyro build-image <name>
# or via API:
curl -X POST /api/images -d '{"name":"custom","dockerfile":"..."}'
```

## Configuration

### Environment variables

| Variable | Description | Default |
|----------|-------------|---------|
| `PYRO_API_KEY` | API key for SDK/CLI | — |
| `PYRO_BASE_URL` | Server URL | `http://localhost:8080` |
| `PYRO_DB` | SQLite database path | `/opt/pyro/db/pyro.db` |
| `PYRO_IMAGES` | Images directory | `/opt/pyro/images` |

### Server flags

```
--listen          API listen address (default :8080)
--db              SQLite path
--images-dir      Base images directory
--max-sandboxes   Max concurrent VMs (default 100)
--max-per-key     Max VMs per API key (default 10)
--rate-limit      Creates per minute per key (default 30)
--pool-size       Warm snapshot pool per image (default 0)
--prometheus      Enable /metrics endpoint
```

## SDKs

| SDK | Package | Docs |
|-----|---------|------|
| Python | [`pyrovm-sdk`](sdk/python/) | [README](sdk/python/README.md) |
| TypeScript | [`@pyrovm/sdk`](sdk/typescript/) | [README](sdk/typescript/README.md) |

## Examples

- [Code Runner](examples/code-runner/) — run user-provided Python code in isolated sandboxes
- [LangChain Agent](examples/langchain-agent/) — give an LLM agent a sandboxed code execution tool

## License

MIT

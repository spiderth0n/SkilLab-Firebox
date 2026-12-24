"""FireboxSession: one microVM, used for one skill execution, always destroyed.

    async with FireboxSession(config, proxy=proxy, completer=fn) as s:
        await s.put_files({"SKILL.md": text})
        verdict = await s.scan()                 # MalSkill runs inside the VM
        reply = await s.complete_via_proxy(req)  # guest -> host secret proxy -> model, key stays on host
    # here the VM is gone: stopped through pyro, verified gone, proxy token revoked

Teardown runs on normal exit, on any exception, and on cancellation. If pyro's DELETE fails it is retried, and the
sandbox's pyro TTL (config.ttl, default 300 s) is the backstop: pyro's reaper kills any VM past its TTL.
"""

from __future__ import annotations

import json
import posixpath
from typing import Any

from pyro_sdk import Pyro, SandboxNotFoundError

from .config import GUEST_DIR, FireboxConfig
from .egress import lockdown_problems
from .errors import FireboxError
from .malskill import REAL_NAMES, STUB_GUEST_PATH, MalskillResult, parse, stub_script
from .proxy import TOKEN_HEADER, SecretProxy

PROFILE_PATH = f"{GUEST_DIR}/profile/style-profile.json"
GONE_STATES = {"stopped", "destroyed", "dead", "killed", "terminated"}


class FireboxSession:
    def __init__(self, config: FireboxConfig | None = None, *, client: Any = None, proxy: SecretProxy | None = None,
                 completer=None, aliases=(), profile: dict[str, Any] | None = None):
        self.config = config or FireboxConfig()
        self._client = client
        self._own_client = client is None
        self.proxy, self._completer, self._aliases = proxy, completer, tuple(aliases)
        self.profile, self.profile_written = profile, False
        self.sandbox: Any = None
        self.token: str | None = None
        self.malskill: MalskillResult | None = None
        self.destroyed = False
        self.teardown_errors: list[str] = []

    @property
    def sandbox_id(self) -> str:
        return getattr(self.sandbox, "id", "") or ""

    # lifecycle -------------------------------------------------------------------------------------------
    async def __aenter__(self) -> FireboxSession:
        try:
            if self._client is None:
                self._client = Pyro(api_key=self.config.pyro_api_key, base_url=self.config.pyro_url,
                                    timeout=float(self.config.exec_timeout + 30))
            if self.config.lockdown:
                problems = lockdown_problems(self.config.bridge, self.config.lockdown_port)
                if problems:
                    raise FireboxError(
                        "egress lockdown is not active on this host: " + "; ".join(problems)
                        + f". Run: sudo PORT={self.config.lockdown_port} scripts/firebox-egress.sh"
                        " (or set FIREBOX_LOCKDOWN=off to opt out; not for production)")
            self.sandbox = await self._client.sandbox.create(image=self.config.image, timeout=self.config.ttl)
            if self.proxy is not None:
                self.token = self.proxy.open_session(self._completer, self._aliases)
            await self.sh('mkdir -p "$FB_DIR/skill" "$FB_DIR/bin" "$FB_DIR/out"', check=True)
            if self.profile:  # before any skill file: the VM starts out knowing whose style it works in
                await self.sh('mkdir -p "$FB_DIR/profile"', check=True)
                await self.sandbox.write_file(PROFILE_PATH, json.dumps(self.profile, ensure_ascii=False))
                self.profile_written = True
        except BaseException:
            await self.close()
            raise
        return self

    async def __aexit__(self, *exc) -> None:
        await self.close()

    async def close(self) -> None:
        """Destroy the VM and revoke the proxy token. Idempotent; never raises over the caller's own error."""
        if self.token and self.proxy is not None:
            self.proxy.close_session(self.token)
        self.token = None
        if self.sandbox is not None and not self.destroyed:
            for _ in range(3):
                try:
                    await self.sandbox.stop()
                    break
                except SandboxNotFoundError:
                    break
                except Exception as exc:  # noqa: BLE001 - retry, then verify below
                    self.teardown_errors.append(f"stop: {type(exc).__name__}: {exc}")
            self.destroyed = await self._verify_gone()
        if self._own_client and self._client is not None:
            try:
                await self._client.close()
            except Exception:  # noqa: BLE001
                pass

    async def _verify_gone(self) -> bool:
        try:
            info = await self._client.sandbox.get(self.sandbox_id)
        except SandboxNotFoundError:
            return True
        except Exception as exc:  # noqa: BLE001
            self.teardown_errors.append(f"verify: {type(exc).__name__}: {exc}")
            return False
        return str(getattr(getattr(info, "info", info), "state", "")).lower() in GONE_STATES

    # guest helpers ---------------------------------------------------------------------------------------
    def guest_env(self) -> dict[str, str]:
        env = {"FB_DIR": GUEST_DIR}
        if self.profile_written:
            env["FB_PROFILE"] = PROFILE_PATH
        if self.proxy is not None and self.token:
            env["FIREBOX_PROXY"] = self.proxy.guest_url(self.config.proxy_guest_host)
            env["FIREBOX_TOKEN"] = self.token  # per-session, revoked at teardown; not a user secret
        return env

    async def sh(self, script: str, env: dict[str, str] | None = None, check: bool = False):
        if self.sandbox is None:
            raise FireboxError("no sandbox")
        res = await self.sandbox.exec(["/bin/sh", "-c", script], env={**self.guest_env(), **(env or {})},
                                      timeout=self.config.exec_timeout)
        if check and res.exit_code != 0:
            raise FireboxError(f"guest command failed ({res.exit_code}): {res.stderr.strip()[:300]}")
        return res

    async def put_files(self, files: dict[str, str | bytes]) -> None:
        for rel, content in files.items():
            norm = posixpath.normpath(rel)
            if norm.startswith(("/", "..")) or norm == ".":
                raise FireboxError(f"bad skill file path {rel!r}")
            d = posixpath.dirname(norm)
            if d:
                await self.sh(f'mkdir -p "$FB_DIR/skill/{d}"', check=True)
            await self.sandbox.write_file(f"{GUEST_DIR}/skill/{norm}", content)

    # MalSkill in the guest -------------------------------------------------------------------------------
    async def scan(self) -> MalskillResult:
        mode = self.config.malskill
        if mode == "auto":  # the old default fell back to the stub; production now requires the real scanner
            mode = "require"
        if mode == "off":
            self.malskill = MalskillResult("safe", 0, "MalSkill scan turned off (FIREBOX_MALSKILL=off)", "off")
            return self.malskill
        if mode not in ("require", "stub"):
            raise FireboxError(f"unknown FIREBOX_MALSKILL mode {mode!r} (require, stub or off)")
        cmd, scanner = "", ""
        if mode != "stub":
            found = await self.sh("command -v " + " || command -v ".join(REAL_NAMES) + " || true")
            cmd = found.stdout.strip().splitlines()[0] if found.stdout.strip() else ""
            scanner = "skillab-malskill"
        if not cmd:
            if mode == "require":
                raise FireboxError("the guest image has no skillab-malskill (FIREBOX_MALSKILL=require, the default); "
                                   "bake SkilLab-MalSkill into the guest image")
            # test-only: the bundled lightweight stub
            await self.sandbox.write_file(STUB_GUEST_PATH, stub_script())
            await self.sh(f'chmod 755 "$FB_DIR/bin/{posixpath.basename(STUB_GUEST_PATH)}"', check=True)
            cmd, scanner = STUB_GUEST_PATH, "firebox-stub"
        res = await self.sh('"$FB_MALSKILL" scan --json "$FB_DIR/skill"', env={"FB_MALSKILL": cmd})
        if res.exit_code not in (0, 1):
            raise FireboxError(f"MalSkill failed in the guest ({res.exit_code}): {res.stderr.strip()[:300]}")
        self.malskill = parse(res.stdout, scanner)
        return self.malskill

    # model call through the host proxy -------------------------------------------------------------------
    async def complete_via_proxy(self, request: dict[str, Any]) -> dict[str, Any]:
        """The guest POSTs the request to the host proxy; the host makes the keyed call and answers the guest."""
        if self.proxy is None or not self.token:
            raise FireboxError("no secret proxy for this session")
        await self.sandbox.write_file(f"{GUEST_DIR}/out/request.json", json.dumps(request))
        await self.sh('wget -q -O "$FB_DIR/out/response.json" --header "Content-Type: application/json" '
                      f'--header "{TOKEN_HEADER}: $FIREBOX_TOKEN" --post-file "$FB_DIR/out/request.json" '
                      '"$FIREBOX_PROXY/v1/complete"', check=True)
        raw = await self.sandbox.read_file(f"{GUEST_DIR}/out/response.json")
        try:
            return json.loads(raw)
        except ValueError as exc:
            raise FireboxError("the proxy reply read back from the guest was not JSON") from exc

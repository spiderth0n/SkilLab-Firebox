"""FireboxRuntime: what SkilLab-Router runs for `runtime: firebox`.

Same shape as the Router's other runtimes: complete(provider, messages, max_tokens, json_mode) -> the provider's
Completion. Per call it:

1. boots a fresh microVM through the pyro SDK,
2. writes the skill's instructions (the system message, which carries SKILL.md) into the guest,
3. runs MalSkill inside the guest and refuses to go on if the skill is judged malicious (FireboxBlocked),
4. has the guest send the model request to the host secret proxy, which makes the keyed provider call on the host
   and answers the guest (the provider key never enters the VM),
5. reads the guest's result back and destroys the VM (always, also on error), then returns the Completion with
   usage["sandbox"] describing what happened.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
from collections.abc import Callable
from typing import Any

from .config import FireboxConfig
from .errors import FireboxBlocked, FireboxError
from .proxy import SecretProxy
from .session import PROFILE_PATH, FireboxSession


def _run_sync(coro):
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with concurrent.futures.ThreadPoolExecutor(1) as pool:  # called from inside an event loop (e.g. the API)
        return pool.submit(asyncio.run, coro).result()


class FireboxRuntime:
    name = "firebox"

    def __init__(self, config: FireboxConfig | None = None, client_factory: Callable[[], Any] | None = None,
                 proxy: SecretProxy | None = None):
        self.config = config or FireboxConfig()
        self._client_factory = client_factory
        self.proxy = proxy
        self.runs: list[dict[str, Any]] = []

    def _proxy(self) -> SecretProxy:
        if self.proxy is None:
            self.proxy = SecretProxy(self.config.proxy_bind, self.config.proxy_port)
        return self.proxy.start()

    def complete(self, provider: Any, messages: list[dict], max_tokens: int = 1200, json_mode: bool = False,
                 profile: dict[str, Any] | None = None):
        """profile is the reviewed style-twin profile. It is written to $FB_PROFILE in the VM before the skill goes in."""
        return _run_sync(self._complete(provider, messages, max_tokens, json_mode, profile))

    async def _complete(self, provider: Any, messages: list[dict], max_tokens: int, json_mode: bool,
                        profile: dict[str, Any] | None = None):
        held: dict[str, Any] = {}

        def completer(req: dict[str, Any]) -> dict[str, Any]:  # runs on the host, in the proxy
            comp = provider.complete(req.get("messages") or messages, max_tokens=int(req.get("max_tokens", max_tokens)),
                                     json_mode=bool(req.get("json_mode", json_mode)))
            held["comp"] = comp
            return {"text": comp.text or "", "finish_reason": comp.finish_reason or "stop", "model": comp.model or ""}

        skill_text = "\n\n".join(m.get("content", "") for m in messages if m.get("role") == "system") or \
            (messages[0].get("content", "") if messages else "")
        client = self._client_factory() if self._client_factory else None
        record: dict[str, Any] = {"runtime": self.name, "image": self.config.image}
        session = FireboxSession(self.config, client=client, proxy=self._proxy(), completer=completer, profile=profile)
        try:
            async with session:
                record["sandbox_id"] = session.sandbox_id
                if session.profile_written:
                    record["style_profile"] = {"profile_id": (profile or {}).get("style_profile", {}).get("profile_id", ""), "path": PROFILE_PATH}
                await session.put_files({"SKILL.md": skill_text})
                verdict = await session.scan()
                record["malskill"] = verdict.to_dict()
                if verdict.blocks(self.config.block_on):
                    raise FireboxBlocked(f"MalSkill (in the VM) judged this skill {verdict.verdict}: {verdict.reason}",
                                         verdict)
                reply = await session.complete_via_proxy({"messages": messages, "max_tokens": max_tokens,
                                                          "json_mode": json_mode})
        finally:
            record["destroyed"] = session.destroyed
            if session.teardown_errors:
                record["teardown_errors"] = session.teardown_errors
            self.runs.append(record)
        if not session.destroyed:
            raise FireboxError(f"sandbox {record.get('sandbox_id')} could not be confirmed destroyed "
                               f"(pyro's TTL reaper will remove it within {self.config.ttl}s)")
        comp = held.get("comp")
        if comp is None:
            raise FireboxError("the guest never reached the host proxy")
        comp.text = reply.get("text", comp.text)  # what the guest received is what we return
        comp.usage = {**(comp.usage or {}), "sandbox": record}
        return comp

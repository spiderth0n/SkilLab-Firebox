"""SkilLab-Firebox: one Firecracker microVM per SkilLab skill execution.

Built on the pyro Python SDK (pyro_sdk), which stays intact. This package adds:

- FireboxSession: create a microVM, run work in it, always destroy it (even on error or cancellation).
- SecretProxy: host-side proxy. Secrets stay on the host; the guest only gets a per-session token.
- MalSkill in the guest: the skill is scanned *inside* the VM with `skillab-malskill scan --json`.
- FireboxRuntime: the runtime SkilLab-Router uses for `runtime: firebox`.
"""

from .config import FireboxConfig
from .errors import FireboxBlocked, FireboxError
from .malskill import MalskillResult
from .proxy import SecretProxy, Upstream
from .session import FireboxSession

__all__ = ["FireboxConfig", "FireboxError", "FireboxBlocked", "MalskillResult", "SecretProxy", "Upstream",
           "FireboxSession", "FireboxRuntime"]
__version__ = "0.1.0"


def __getattr__(name):  # lazy, so importing the package never needs the router
    if name == "FireboxRuntime":
        from .router_backend import FireboxRuntime
        return FireboxRuntime
    raise AttributeError(name)

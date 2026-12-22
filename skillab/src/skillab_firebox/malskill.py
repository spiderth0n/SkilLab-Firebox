"""MalSkill inside the guest.

The scan runs in the microVM, never on the host: the skill's files are written into the guest and the guest runs
`skillab-malskill scan --json <dir>` (the SkilLab-MalSkill CLI contract). By default (FIREBOX_MALSKILL=require) the image must
have the real scanner; otherwise the scan fails and the run stops. The small bundled stub
(guest/skillab-malskill-stub.sh) is used only in the explicit test-only mode FIREBOX_MALSKILL=stub.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from importlib import resources
from typing import Any

from .config import GUEST_DIR
from .errors import FireboxError

SCAN_COMMAND = "skillab-malskill scan --json"
REAL_NAMES = ("skillab-malskill", "malskill")
STUB_GUEST_PATH = f"{GUEST_DIR}/bin/skillab-malskill"
RANK = {"safe": 0, "suspicious": 1, "malicious": 2}


@dataclass
class MalskillResult:
    verdict: str
    score: int
    reason: str
    scanner: str  # "skillab-malskill" (real, in the image), "firebox-stub" or "off"
    raw: dict[str, Any] = field(default_factory=dict)

    def blocks(self, block_on: str = "malicious") -> bool:
        return RANK.get(self.verdict, 2) >= RANK.get(block_on, 2)

    def to_dict(self) -> dict[str, Any]:
        return {"verdict": self.verdict, "score": self.score, "reason": self.reason, "scanner": self.scanner}


def stub_script() -> str:
    return resources.files("skillab_firebox").joinpath("guest/skillab-malskill-stub.sh").read_text()


def parse(stdout: str, scanner: str) -> MalskillResult:
    try:
        data = json.loads(stdout.strip().splitlines()[-1] if stdout.strip() else "")
        reports = data.get("reports") or []
    except (ValueError, AttributeError) as exc:
        raise FireboxError(f"MalSkill output in the guest was not JSON: {stdout[:200]!r}") from exc
    if not reports:
        raise FireboxError("MalSkill found no skill to scan in the guest")
    worst = max(reports, key=lambda r: (RANK.get(r.get("verdict"), 2), r.get("score", 0)))
    return MalskillResult(verdict=worst.get("verdict", "malicious"), score=int(worst.get("score", 0)),
                          reason=worst.get("reason", ""), scanner=worst.get("scanner") or scanner, raw=data)

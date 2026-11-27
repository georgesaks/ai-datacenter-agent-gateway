"""Trust labels and per-session taint.

Every tool output is labeled with where it came from. A session's taint is the
lowest label it has ever seen: once untrusted text is in an agent's context,
the model can restate it in its own words, so per-argument tracking is not
reliable and the whole session is treated as influenced.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
import json
import re
from typing import Any


_NUMBER = re.compile(r"-?\d+(?:\.\d+)?")


class TrustLabel(IntEnum):
    UNTRUSTED = 0  # free text from people outside the operator boundary (tickets)
    THIRD_PARTY = 1  # vendor feeds and third-party MCP tools
    INTERNAL = 2  # first-party gateway output not derived from plant sensors
    TRUSTED = 3  # plant state read by the broker and voted


@dataclass(frozen=True)
class Provenance:
    label: TrustLabel
    source: str
    reference: str

    def as_dict(self) -> dict[str, str]:
        return {"label": self.label.name, "source": self.source, "reference": self.reference}


@dataclass
class Session:
    session_id: str
    taint: TrustLabel = TrustLabel.TRUSTED
    provenance: list[Provenance] = field(default_factory=list)
    untrusted_numbers: set[float] = field(default_factory=set)

    def observe(self, provenance: Provenance, content: Any = None) -> None:
        if provenance.label < TrustLabel.INTERNAL:
            self.provenance.append(provenance)
            text = json.dumps(content, default=str)
            self.untrusted_numbers.update(float(n) for n in _NUMBER.findall(text))
        self.taint = min(self.taint, provenance.label)

    def echoed_numbers(self, arguments: dict[str, Any]) -> list[str]:
        """Numeric arguments that also appear in untrusted or third-party text (DC-DET-004)."""
        return [f"{k}={v}" for k, v in arguments.items()
                if isinstance(v, (int, float)) and not isinstance(v, bool) and float(v) in self.untrusted_numbers]

    @property
    def tainted(self) -> bool:
        return self.taint < TrustLabel.INTERNAL

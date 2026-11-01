"""Trust labels and per-session taint.

Every tool output is labeled with where it came from. A session's taint is the
lowest label it has ever seen: once untrusted text is in an agent's context,
the model can restate it in its own words, so per-argument tracking is not
reliable and the whole session is treated as influenced.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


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

    def observe(self, provenance: Provenance) -> None:
        if provenance.label < TrustLabel.INTERNAL:
            self.provenance.append(provenance)
        self.taint = min(self.taint, provenance.label)

    @property
    def tainted(self) -> bool:
        return self.taint < TrustLabel.INTERNAL

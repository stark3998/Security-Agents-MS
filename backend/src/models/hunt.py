# src/models/hunt.py
"""Data models for the hypothesis-driven threat hunt loop."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Literal

HypothesisVerdict = Literal["confirmed", "denied", "partial", "insufficient", "open"]


@dataclass
class HypothesisRecord:
    """A single hypothesis tested during a hunt iteration."""

    text: str
    signals_tried: list[str] = field(default_factory=list)
    evidence_summary: str = ""
    verdict: HypothesisVerdict = "open"
    confidence: str = "Low"
    pivot_to: str = ""


@dataclass
class HuntSession:
    """State accumulated across all hypothesis iterations for one hunt objective."""

    objective: str
    hypotheses: list[HypothesisRecord] = field(default_factory=list)
    iocs_discovered: list[dict] = field(default_factory=list)
    concluded: bool = False
    conclusion: str = ""

    def to_dict(self) -> dict:
        """Serialise to a plain dict (safe for JSON encoding)."""
        return {
            "objective": self.objective,
            "hypotheses": [vars(h) for h in self.hypotheses],
            "iocs_discovered": self.iocs_discovered,
            "concluded": self.concluded,
            "conclusion": self.conclusion,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "HuntSession":
        """Deserialise from a plain dict produced by :meth:`to_dict`."""
        s = cls(objective=d.get("objective", ""))
        for h in d.get("hypotheses", []):
            s.hypotheses.append(HypothesisRecord(**h))
        s.iocs_discovered = d.get("iocs_discovered", [])
        s.concluded = d.get("concluded", False)
        s.conclusion = d.get("conclusion", "")
        return s

    def to_json(self) -> str:
        """Serialise the full session to a JSON string."""
        return json.dumps(self.to_dict())

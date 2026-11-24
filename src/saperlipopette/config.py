"""Critical-transactions referential and score weights.

The built-in referential below is the editable default (pure Python, always loads). A site can
override it with ``--critical-tcodes <file>`` in TOML (needs Python >= 3.11 or ``tomli``) or JSON.
A shipped example lives at ``data/critical_tcodes.toml``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

# severity, impact, auth objects. SUIM "by transaction" only proves S_TCODE (see README).
BUILTIN_TCODES: dict[str, dict] = {
    "SM49": {
        "severity": "critical",
        "impact": "Execute external OS commands",
        "auth_objects": ["S_LOG_COM", "S_RZL_ADM"],
    },
    "SM69": {
        "severity": "critical",
        "impact": "Maintain/execute external OS commands",
        "auth_objects": ["S_LOG_COM", "S_RZL_ADM"],
    },
    "SE38": {
        "severity": "critical",
        "impact": "Run arbitrary ABAP reports",
        "auth_objects": ["S_DEVELOP", "S_PROGRAM"],
    },
    "SA38": {"severity": "critical", "impact": "Run arbitrary ABAP reports", "auth_objects": ["S_PROGRAM"]},
    "SE80": {
        "severity": "critical",
        "impact": "ABAP workbench: create/modify and run code",
        "auth_objects": ["S_DEVELOP"],
    },
    "SE37": {"severity": "critical", "impact": "Create/run function modules", "auth_objects": ["S_DEVELOP"]},
    "SE16": {
        "severity": "high",
        "impact": "Read any table (hash tables, data exfiltration)",
        "auth_objects": ["S_TABU_DIS", "S_TABU_NAM"],
    },
    "SE16N": {
        "severity": "high",
        "impact": "Read/maintain any table",
        "auth_objects": ["S_TABU_DIS", "S_TABU_NAM"],
    },
    "SE17": {"severity": "high", "impact": "Display table contents", "auth_objects": ["S_TABU_DIS"]},
    "SU01": {
        "severity": "critical",
        "impact": "User admin: create users, reset passwords, grant roles",
        "auth_objects": ["S_USER_GRP", "S_USER_AGR"],
    },
    "SU02": {"severity": "high", "impact": "Maintain authorization profiles", "auth_objects": ["S_USER_PRO"]},
    "SU10": {"severity": "critical", "impact": "Mass user maintenance", "auth_objects": ["S_USER_GRP"]},
    "PFCG": {
        "severity": "critical",
        "impact": "Role maintenance: grant any authorization",
        "auth_objects": ["S_USER_AGR", "S_USER_AUT"],
    },
    "SM59": {
        "severity": "high",
        "impact": "RFC destinations: pivot to other systems",
        "auth_objects": ["S_RFC_ADM"],
    },
    "STMS": {
        "severity": "high",
        "impact": "Transport management: move code between systems",
        "auth_objects": ["S_CTS_ADMI"],
    },
    "SM36": {
        "severity": "medium",
        "impact": "Schedule background jobs",
        "auth_objects": ["S_BTCH_ADM", "S_BTCH_JOB"],
    },
    "SM37": {
        "severity": "medium",
        "impact": "Monitor/manage background jobs",
        "auth_objects": ["S_BTCH_JOB"],
    },
    "RZ10": {
        "severity": "high",
        "impact": "Edit profile parameters (security settings)",
        "auth_objects": ["S_RZL_ADM"],
    },
    "RZ11": {
        "severity": "medium",
        "impact": "Display/maintain profile parameters",
        "auth_objects": ["S_RZL_ADM"],
    },
}

BUILTIN_SCORE = {
    "severity_weight": {"critical": 100, "high": 40, "medium": 15},
    "type_weight": {"A": 1.0, "S": 1.0, "B": 0.6, "C": 0.6, "L": 0.0},
    "password_known": 3.0,
    "exploitable": 2.0,
}


@dataclass(slots=True, frozen=True)
class CriticalTcode:
    tcode: str
    severity: str
    impact: str
    auth_objects: tuple[str, ...]


@dataclass(slots=True)
class ScoreConfig:
    severity_weight: dict[str, int]
    type_weight: dict[str, float]
    password_known: float
    exploitable: float


@dataclass(slots=True)
class Referential:
    tcodes: dict[str, CriticalTcode]
    score: ScoreConfig

    def severity(self, tcode: str) -> str | None:
        ct = self.tcodes.get(tcode.upper())
        return ct.severity if ct else None

    def is_critical(self, tcode: str) -> bool:
        return tcode.upper() in self.tcodes


def _load_file(path: Path) -> dict:
    if path.suffix.lower() == ".json":
        return json.loads(path.read_text(encoding="utf-8"))
    try:
        import tomllib
    except ModuleNotFoundError:  # pragma: no cover
        try:
            import tomli as tomllib  # type: ignore[no-redef]
        except ModuleNotFoundError as exc:
            raise RuntimeError(
                f"reading {path.name} needs Python >= 3.11 (tomllib) or the 'tomli' package; "
                "or provide the override as .json"
            ) from exc
    with path.open("rb") as fh:
        return tomllib.load(fh)


def _build(data: dict) -> Referential:
    score_raw = {**BUILTIN_SCORE, **data.get("score", {})}
    score = ScoreConfig(
        severity_weight={k: int(v) for k, v in score_raw["severity_weight"].items()},
        type_weight={k.upper(): float(v) for k, v in score_raw["type_weight"].items()},
        password_known=float(score_raw["password_known"]),
        exploitable=float(score_raw["exploitable"]),
    )
    raw_tcodes = data.get("tcodes", BUILTIN_TCODES)
    tcodes = {
        name.upper(): CriticalTcode(
            tcode=name.upper(),
            severity=str(entry.get("severity", "medium")),
            impact=str(entry.get("impact", "")),
            auth_objects=tuple(entry.get("auth_objects", [])),
        )
        for name, entry in raw_tcodes.items()
    }
    return Referential(tcodes=tcodes, score=score)


@lru_cache(maxsize=4)
def load_referential(path: str | None = None) -> Referential:
    """Built-in referential, or an override from a TOML/JSON file."""
    if path:
        return _build(_load_file(Path(path)))
    return _build({"tcodes": BUILTIN_TCODES, "score": BUILTIN_SCORE})

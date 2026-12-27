"""CVSS v3.1 base scores, following section 7 of the FIRST specification."""
from __future__ import annotations

_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": 0.0, "C": 0.0},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PREFIX = "CVSS:3.1/"


def _roundup(value: float) -> float:
    """Round up to one decimal without floating point surprises (specification appendix A)."""
    scaled = round(value * 100000)
    return scaled / 100000 if scaled % 10000 == 0 else (scaled // 10000 + 1) / 10


def score(vector: str) -> tuple[float, str]:
    """Return (score, rating) of a full base vector, or raise ValueError."""
    if not vector.startswith(_PREFIX):
        raise ValueError(f"a CVSS vector starts with {_PREFIX}")
    pairs = [part.partition(":")[::2] for part in vector[len(_PREFIX):].split("/")]
    metrics = dict(pairs)
    if len(pairs) != len(metrics) or set(metrics) != set(_WEIGHTS):
        raise ValueError(f"a CVSS vector needs each of {', '.join(_WEIGHTS)} exactly once")
    for name, value in metrics.items():
        if value not in _WEIGHTS[name]:
            raise ValueError(f"CVSS {name} cannot be {value!r}")
    w = {name: _WEIGHTS[name][value] for name, value in metrics.items()}
    changed = metrics["S"] == "C"
    if changed:
        w["PR"] = {"N": 0.85, "L": 0.68, "H": 0.5}[metrics["PR"]]
    base = 1 - (1 - w["C"]) * (1 - w["I"]) * (1 - w["A"])
    impact = 7.52 * (base - 0.029) - 3.25 * (base - 0.02) ** 15 if changed else 6.42 * base
    if impact <= 0:
        return 0.0, "none"
    exploitability = 8.22 * w["AV"] * w["AC"] * w["PR"] * w["UI"]
    value = _roundup(min((1.08 if changed else 1) * (impact + exploitability), 10))
    return value, next(name for floor, name in ((9, "critical"), (7, "high"), (4, "medium"), (0.1, "low")) if value >= floor)

# Module 6 — recompute browser scores from bounded categorical evidence.
import json
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter
from .redirects import Host

POLICY = json.loads((Path(__file__).resolve().parents[1] /
                     "extension/modules/cryptojacking/policy.json").read_text())


class Observation(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    signals: dict[Literal["inline","script","pool","wasm","worker"], Annotated[int, Field(ge=1, le=3)]]
    score: int


def assess(report):
    TypeAdapter(Host).validate_python(report.target)
    if report.outcome == "Blocked":
        if report.evidence != {"ruleId": 1} or type(report.evidence["ruleId"]) is not int or report.verdict != "High Threat":
            raise ValueError("Unexpected mining block")
        return {"resourceHost": POLICY["scriptHost"], "cpu": "Unknown"}
    obs = Observation.model_validate(report.evidence)
    keys = set(obs.signals)
    score = sum(POLICY["weights"][key] for key in keys)
    high = "pool" in keys and bool(keys & {"script","inline"}) and score >= POLICY["high"]
    if (report.outcome != "Detected" or score != obs.score or score < POLICY["review"] or
            not keys & {"script","inline","pool"} or report.verdict != ("High Threat" if high else "Suspicious")):
        raise ValueError("Inconsistent mining evidence")
    hosts = [POLICY[key+"Host"] for key in ("script","pool") if key in keys]
    return {"resourceHosts": hosts, "cpu": "Unknown"}

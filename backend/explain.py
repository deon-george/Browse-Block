# Module 1 — TreeSHAP explanations for URL phishing incidents.
import hashlib
import math
from functools import lru_cache
from pathlib import Path

import numpy as np
import xgboost as xgb

MODEL = Path(__file__).resolve().parents[1] / "extension/modules/url/model.json"
LABELS = {
    "having_IP_Address": "IPv4 address as hostname",
    "URL_Length": "URL length category",
    "having_At_Symbol": "@ symbol in the address",
    "double_slash_redirecting": "Additional double slash",
    "Prefix_Suffix": "Hyphen in hostname",
    "having_Sub_Domain": "Hostname depth category",
    "SSLfinal_State": "HTTPS scheme",
    "HTTPS_token": "HTTPS text in an HTTP hostname",
    "port": "Nonstandard port",
}


def observation(name, value):
    if name not in LABELS:
        return "Extractor supplied a default value"
    if name == "URL_Length":
        return {1: "Under 54 characters", 0: "54–75 characters", -1: "Over 75 characters"}[value]
    if name == "having_Sub_Domain":
        return {-1: "One dot in hostname", 0: "Two dots in hostname", 1: "Zero or at least three dots"}[value]
    return "Present" if value == 1 else "Absent"


@lru_cache(maxsize=1)
def model():
    booster = xgb.Booster(params={"nthread": 1})
    booster.load_model(MODEL)
    return booster, hashlib.sha256(MODEL.read_bytes()).hexdigest()


def explain(evidence):
    booster, version = model()
    if evidence.get("model") != version:
        return {"status": "Unavailable for this model version"}
    values = evidence.get("vector", [])
    if not isinstance(values, list) or len(values) != booster.num_features() or any(v not in (-1, 0, 1) for v in values):
        return {"status": "Invalid feature vector"}
    matrix = xgb.DMatrix(np.array([values], dtype=np.float32), feature_names=booster.feature_names, nthread=1)
    contributions = booster.predict(matrix, pred_contribs=True)[0]
    margin = float(contributions.sum())
    probability = 1 / (1 + math.exp(-margin))
    score = evidence.get("probability")
    if not isinstance(score, (int, float)) or not math.isclose(probability, score, abs_tol=0.00005):
        return {"status": "Browser and backend predictions differ"}
    factors = []
    for name, value, weight in zip(booster.feature_names, values, contributions[:-1]):
        factors.append(dict(feature=name, label=LABELS.get(name, name.replace("_", " ")),
                            value=value, observation=observation(name, value), observed=name in LABELS, contribution=float(weight)))
    return dict(status="Ready", method="TreeSHAP", unit="log-odds", baseline=float(contributions[-1]),
                factors=sorted(factors, key=lambda f: abs(f["contribution"]), reverse=True))

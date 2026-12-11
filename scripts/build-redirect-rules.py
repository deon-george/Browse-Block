# Module 4 — reproducible exact-host subset from the local phishing snapshot.
import gzip
import json
import re
from pathlib import Path

root = Path(__file__).resolve().parents[1] / "extension/modules"
rules = []
for path in sorted((root / "credentials/known_hosts").glob("*.txt.gz")):
    with gzip.open(path, "rt") as hosts:
        for line in hosts:
            host = line.strip()
            if re.fullmatch(r"[a-z0-9-]{12,63}\.[a-z]{2,12}", host) and "metamask" in host and "-" in host:
                rules.append(dict(id=len(rules)+1,
                                  action=dict(type="redirect", redirect=dict(extensionPath="/modules/redirect/blocked.html")),
                                  condition=dict(resourceTypes=["main_frame"],
                                                 regexFilter=r"^https?://" + host.replace(".", r"\.") + r"(:[0-9]+)?/")))
                break
if not rules:
    raise ValueError("Empty redirect ruleset")
# Module 5 — block the same exact host sample only in iframe requests.
frame_rules = [dict(id=r["id"], action={"type":"block"}, condition={**r["condition"], "resourceTypes":["sub_frame"]}) for r in rules]
(root / "clickjacking/rules.json").write_text(json.dumps(frame_rules, indent=2)+"\n")
(root / "redirect/rules.json").write_text(json.dumps(rules, indent=2)+"\n")

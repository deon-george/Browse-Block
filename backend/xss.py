# Module 2 — explain static source/sink evidence without receiving JavaScript or page data.
def analyze_xss(evidence):
    source, sink = evidence.get("source"), evidence.get("sink")
    if source == "insecure external URL" and sink == "script.src":
        return "An HTTPS document referenced a script on another host over HTTP. Execution was not observed."
    if source == "decoded literal" and sink == "eval":
        return "The syntax tree contains an eval call with a decoded literal argument."
    if source in ("location.hash", "location.search", "location.href"):
        if sink in ("write", "writeln", "innerHTML", "outerHTML"):
            return f"The inline script passes {source} directly into an HTML-writing operation ({sink})."
        if sink == "eval":
            return f"The inline script passes {source} directly to JavaScript evaluation."
    if evidence.get("ruleId") == 1:
        return "Chrome matched a block rule for a compromised Ledger Connect Kit release."
    return None

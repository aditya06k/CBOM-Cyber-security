"""Build the scan report and a CycloneDX 1.6 CBOM."""

from __future__ import annotations

import hashlib
import uuid
from collections import defaultdict
from datetime import datetime, timezone

from crypto_catalog import CLASSIFICATIONS, KEY, PLAYBOOK, QV, REVIEW, SAFE, WEAK, info
from risk_scorer import component_score, overall

TOOL = {"vendor": "CryptoPulse", "name": "CryptoPulse CBOM Scanner", "version": "2.0.0"}
MAX_EVIDENCE = 200          # evidence rows kept per component (counts stay exact)
_CONF_ORDER = {"high": 3, "medium": 2, "low": 1}
_CLASS_ORDER = {c: i for i, c in enumerate(CLASSIFICATIONS)}


def build_components(findings: list[dict]) -> list[dict]:
    groups: dict[str, list[dict]] = defaultdict(list)
    for f in findings:
        groups[f["algorithm"]].append(f)

    components = []
    for algo, items in groups.items():
        meta = info(algo)
        best = max(items, key=lambda f: _CONF_ORDER[f["confidence"]])["confidence"]
        weak_key = any(f["weak_key"] for f in items)
        counted = [f for f in items if f["confidence"] != "low"]
        informational = not counted
        files = sorted({f["filename"] for f in counted or items})
        items.sort(key=lambda f: (-_CONF_ORDER[f["confidence"]], f["filename"], f["line_number"]))
        notes = []
        if weak_key:
            notes.append("Key size below 2048 bits detected: already below NIST's 112-bit minimum (SP 800-131A).")
        components.append(dict(
            id=hashlib.sha1(algo.encode()).hexdigest()[:10],
            name=algo,
            family=meta["family"],
            primitive=meta["primitive"],
            classification=meta["classification"],
            severity=meta["severity"],
            risk_score=component_score(meta["severity"], best, weak_key),
            confidence=best,
            informational=informational,
            occurrences=len(counted),
            mentions=len(items) - len(counted),
            files=len(files),
            file_list=files[:50],
            quantum_level=meta["quantum_level"],
            replacement=meta["replacement"],
            standards=meta["standards"],
            status=meta["status"],
            deadline=meta["deadline"],
            rationale=meta["rationale"],
            playbook=PLAYBOOK.get(meta["primitive"], PLAYBOOK["other"]) if meta["classification"] not in (SAFE,) else [],
            notes=notes,
            evidence=[dict(file=f["filename"], line=f["line_number"], snippet=f["code_snippet"],
                           snippet_start=f["snippet_start"], confidence=f["confidence"],
                           detection=f["detection_method"], match=f["match"]) for f in items[:MAX_EVIDENCE]],
        ))
    components.sort(key=lambda c: (c["informational"], -c["risk_score"], _CLASS_ORDER[c["classification"]], -c["occurrences"]))
    return components


def build_report(findings: list[dict], libraries: list[dict], scan_meta: dict) -> dict:
    components = build_components(findings)
    ov = overall(components)
    active = [c for c in components if not c["informational"]]

    counts = {cls: dict(components=0, occurrences=0) for cls in CLASSIFICATIONS}
    for c in active:
        counts[c["classification"]]["components"] += 1
        counts[c["classification"]]["occurrences"] += c["occurrences"]

    # file hot-spots: sum of component scores per file, weighted by occurrences (capped)
    per_file: dict[str, dict] = defaultdict(lambda: dict(score=0, findings=0, worst=0, algorithms=set()))
    for f in findings:
        if f["confidence"] == "low":
            continue
        sev = info(f["algorithm"])["severity"]
        pf = per_file[f["filename"]]
        pf["findings"] += 1
        pf["worst"] = max(pf["worst"], sev)
        if sev:
            pf["algorithms"].add(f["algorithm"])
    hotspots = sorted(
        (dict(file=k, findings=v["findings"], worst=v["worst"], algorithms=sorted(v["algorithms"]))
         for k, v in per_file.items() if v["worst"] > 0),
        key=lambda x: (-x["worst"], -len(x["algorithms"]), -x["findings"]),
    )[:10]

    deadlines = sorted({c["deadline"] for c in active if c["deadline"] and c["classification"] != SAFE})
    summary = dict(
        **ov,
        counts=counts,
        total_occurrences=sum(c["occurrences"] for c in active),
        algorithms_found=len(active),
        mentions=sum(c["mentions"] for c in components),
        needs_migration=sum(1 for c in active if c["classification"] in (QV, WEAK, KEY)),
        hotspots=hotspots,
        nearest_deadline=deadlines[0] if deadlines else None,
        pq_libraries=sum(1 for l in libraries if l["post_quantum"]),
    )
    report = dict(
        scan=dict(id=str(uuid.uuid4()), timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                  tool=TOOL, **scan_meta),
        summary=summary,
        components=components,
        libraries=libraries,
    )
    report["cbom"] = to_cyclonedx(report)
    return report


_CDX_PRIMITIVE = {"pke": "pke", "signature": "signature", "key-agree": "key-agree", "kem": "kem", "hash": "hash",
                  "block-cipher": "block-cipher", "stream-cipher": "stream-cipher", "ae": "ae", "mac": "mac"}


def to_cyclonedx(report: dict) -> dict:
    """CycloneDX 1.6 CBOM (cryptographic-asset components with occurrence evidence)."""
    comps = []
    for c in report["components"]:
        if c["informational"]:
            continue
        crypto: dict = {}
        if c["classification"] == KEY:
            crypto = {"assetType": "related-crypto-material",
                      "relatedCryptoMaterialProperties": {"type": "private-key" if c["name"] == "Private key" else "secret-key"}}
        elif c["primitive"] == "other" and c["family"] == "TLS":
            crypto = {"assetType": "protocol", "protocolProperties": {"type": "tls"}}
        else:
            crypto = {"assetType": "algorithm", "algorithmProperties": {
                "primitive": _CDX_PRIMITIVE.get(c["primitive"], "other"),
                "nistQuantumSecurityLevel": c["quantum_level"],
            }}
        comps.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto-{c['id']}",
            "name": c["name"],
            "cryptoProperties": crypto,
            "evidence": {"occurrences": [{"location": e["file"], "line": e["line"]}
                                         for e in c["evidence"] if e["confidence"] != "low"][:100]},
            "properties": [
                {"name": "cryptopulse:classification", "value": c["classification"]},
                {"name": "cryptopulse:riskScore", "value": str(c["risk_score"])},
                {"name": "cryptopulse:occurrences", "value": str(c["occurrences"])},
                *([{"name": "cryptopulse:nistReplacement", "value": c["replacement"]}] if c["replacement"] else []),
            ],
        })
    for lib in report["libraries"]:
        comps.append({"type": "library", "bom-ref": f"lib-{lib['ecosystem']}-{lib['package']}", "name": lib["package"],
                      "properties": [{"name": "cryptopulse:postQuantum", "value": str(lib["post_quantum"]).lower()},
                                     {"name": "cryptopulse:status", "value": lib["status"]}]})
    scan = report["scan"]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{scan['id']}",
        "version": 1,
        "metadata": {
            "timestamp": scan["timestamp"],
            "tools": {"components": [{"type": "application", "author": TOOL["vendor"], "name": TOOL["name"], "version": TOOL["version"]}]},
            "component": {"type": "application", "name": scan.get("target", "scanned-project"), "bom-ref": "root"},
        },
        "components": comps,
    }

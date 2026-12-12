"""Migration roadmap: deterministic NIST plan, optionally refined by a free Groq model.

Only algorithm names, counts, file paths and library names are sent to the
model. Source code never leaves the server.
"""

from __future__ import annotations

import json
import logging
import os
import re

from crypto_catalog import KEY, QV, REVIEW, SAFE, WEAK

log = logging.getLogger("cbom.ai")
_PLACEHOLDERS = {"", "your_key_here", "YOUR_KEY_HERE", "your-key-here"}
MODELS = [m for m in [os.getenv("GROQ_MODEL"), "openai/gpt-oss-120b", "llama-3.3-70b-versatile", "openai/gpt-oss-20b"] if m]
_working_model: str | None = None


def ai_enabled() -> bool:
    return os.getenv("GROQ_API_KEY", "").strip() not in _PLACEHOLDERS


# --------------------------------------------------------------------------- deterministic plan

def rule_based_plan(report: dict) -> dict:
    comps = [c for c in report["components"] if not c["informational"] and c["classification"] != SAFE]
    by = lambda *classes: [c for c in comps if c["classification"] in classes]  # noqa: E731
    keys = by(KEY)
    broken = [c for c in by(WEAK) if c["severity"] >= 75]
    deprecated = [c for c in by(WEAK) if c["severity"] < 75] + by(REVIEW)
    kex = [c for c in by(QV) if c["primitive"] in ("key-agree", "pke", "other")]
    sigs = [c for c in by(QV) if c["primitive"] == "signature"]
    names = lambda cs: [c["name"] for c in cs]  # noqa: E731

    phases = []
    if keys or broken:
        phases.append(dict(
            name="Contain exposures", timeframe="0-30 days",
            components=names(keys + broken),
            actions=([f"Revoke and rotate exposed key material ({', '.join(names(keys))}); purge it from Git history."] if keys else [])
                    + [f"Replace {c['name']} with {c['replacement']}." for c in broken],
        ))
    if deprecated:
        phases.append(dict(
            name="Retire deprecated cryptography", timeframe="1-6 months",
            components=names(deprecated),
            actions=[f"Replace {c['name']} with {c['replacement']}." for c in deprecated],
        ))
    if kex:
        phases.append(dict(
            name="Quantum-safe key establishment", timeframe="3-12 months",
            components=names(kex),
            actions=["Prioritise key exchange: harvest-now-decrypt-later makes today's handshakes the first target.",
                     "Enable hybrid X25519MLKEM768 in TLS where supported, then move to ML-KEM-768 (FIPS 203).",
                     *[f"{c['name']}: {c['replacement']}." for c in kex]],
        ))
    if sigs:
        phases.append(dict(
            name="Post-quantum signatures", timeframe="6-24 months",
            components=names(sigs),
            actions=["Migrate long-lived signatures (code signing, certificates, firmware) first.",
                     *[f"{c['name']}: {c['replacement']}." for c in sigs]],
        ))
    if kex or sigs:
        phases.append(dict(
            name="Complete NIST IR 8547 transition", timeframe="Before 2030 / 2035",
            components=names(kex + sigs),
            actions=["Remove remaining RSA/ECC by 2030 (deprecated) and in all cases before 2035 (disallowed).",
                     "Build crypto-agility: centralise algorithm choices behind configuration so future swaps are cheap."],
        ))

    s = report["summary"]
    if comps:
        top = comps[0]
        summary = (f"The scan found {s['algorithms_found']} cryptographic algorithm types across "
                   f"{s['total_occurrences']} usages, with an overall risk of {s['risk_score']}/100 ({s['risk_level']}). "
                   f"The most urgent issue is {top['name']}: {top['rationale']}")
    else:
        summary = "No quantum-vulnerable or weak cryptography was detected with sufficient confidence."
    return dict(executive_summary=summary, phases=phases,
                quick_wins=[f"Swap {c['name']} for {c['replacement'].split(' (')[0]}." for c in broken + deprecated][:4])


# --------------------------------------------------------------------------- AI refinement

def _payload(report: dict) -> dict:
    s = report["summary"]
    return dict(
        target=report["scan"].get("target"),
        risk_score=s["risk_score"], risk_level=s["risk_level"], quantum_readiness_pct=s["quantum_readiness"],
        findings=[dict(algorithm=c["name"], classification=c["classification"], primitive=c["primitive"],
                       occurrences=c["occurrences"], files=c["files"], example_files=c["file_list"][:3],
                       nist_replacement=c["replacement"], status=c["status"])
                  for c in report["components"] if not c["informational"]][:25],
        libraries=[dict(name=l["name"], post_quantum=l["post_quantum"], status=l["status"]) for l in report["libraries"]][:15],
    )


_SYSTEM = (
    "You are a principal cryptography engineer writing a post-quantum migration plan for a security team. "
    "Base every recommendation strictly on the findings provided and on NIST guidance: FIPS 203 (ML-KEM), "
    "FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), NIST IR 8547 (quantum-vulnerable algorithms deprecated after 2030, "
    "disallowed after 2035), SP 800-131A Rev. 2. Do not invent findings, files or libraries. "
    "Respond with JSON only."
)
_SCHEMA = (
    '{"executive_summary": "3-4 sentences for leadership", '
    '"phases": [{"name": "...", "timeframe": "...", "components": ["algorithm names from findings"], '
    '"actions": ["concrete engineering actions, mention files where useful"]}], '
    '"quick_wins": ["up to 4 low-effort fixes"], "risk_if_ignored": "1-2 sentences"}'
)


def _parse(text: str) -> dict | None:
    text = re.sub(r"^```(?:json)?|```$", "", text.strip(), flags=re.MULTILINE).strip()
    m = re.search(r"\{[\s\S]*\}", text)
    try:
        data = json.loads(m.group(0) if m else text)
    except (json.JSONDecodeError, AttributeError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("phases"), list):
        return None
    return data


def ai_plan(report: dict) -> dict:
    """Return {"source": "ai"|"rules", "model": str|None, "plan": {...}, "note": str|None}."""
    global _working_model
    base = rule_based_plan(report)
    if not ai_enabled():
        return dict(source="rules", model=None, plan=base, note="GROQ_API_KEY not configured; showing the NIST rule-based plan.")
    if not any(not c["informational"] and c["classification"] != SAFE for c in report["components"]):
        return dict(source="rules", model=None, plan=base, note=None)

    from groq import Groq
    client = Groq(api_key=os.environ["GROQ_API_KEY"], timeout=40.0, max_retries=1)
    prompt = (f"Findings (JSON):\n{json.dumps(_payload(report))}\n\nBaseline rule-based plan (improve it, keep it accurate):\n"
              f"{json.dumps(base)}\n\nReturn JSON exactly in this shape: {_SCHEMA}")
    candidates = ([_working_model] if _working_model else []) + [m for m in MODELS if m != _working_model]
    last_error = None
    for model in candidates:
        try:
            extra = {"reasoning_effort": "low"} if "gpt-oss" in model else {}
            resp = client.chat.completions.create(
                model=model, temperature=0.2, max_completion_tokens=2500,
                response_format={"type": "json_object"},
                messages=[{"role": "system", "content": _SYSTEM}, {"role": "user", "content": prompt}], **extra)
            plan = _parse(resp.choices[0].message.content or "")
            if plan:
                _working_model = model
                return dict(source="ai", model=model, plan=plan, note=None)
            last_error = "unparseable response"
        except Exception as exc:  # model retired, rate limit, timeout ...
            last_error = f"{type(exc).__name__}: {str(exc)[:160]}"
            log.warning("Groq model %s failed: %s", model, last_error)
            if "invalid_api_key" in str(exc) or "401" in str(exc):
                break
    return dict(source="rules", model=None, plan=base, note=f"AI model unavailable ({last_error}); showing the NIST rule-based plan.")

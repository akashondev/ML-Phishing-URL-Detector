from datetime import datetime, timezone
from typing import Any, Optional


def calculate_holistic_verdict(
    ml_result: dict[str, Any],
    vt_result: Optional[dict[str, Any]] = None,
    whois_result: Optional[dict[str, Any]] = None,
    dns_result: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Combines ML prediction with VirusTotal, WHOIS, and DNS intelligence into a unified verdict."""
    # 1. ML Model (Base Weight: 55%)
    ml_conf = float(ml_result.get("confidence", 50.0))
    is_phish = bool(ml_result.get("is_phishing", False))
    prob_phishing = float(
        ml_result.get(
            "probability_phishing",
            (ml_conf / 100.0) if is_phish else max(0.0, 100.0 - ml_conf) / 100.0,
        )
    )
    prob_legit = float(
        ml_result.get("probability_legitimate", max(0.0, 1.0 - prob_phishing))
    )
    ml_risk = round(prob_phishing, 4)

    if not is_phish:
        ml_note = f"Verified Legitimate ({prob_legit * 100:.1f}% confidence)"
        ml_detail = f"{ml_note}, 0.0% risk added"
    else:
        ml_note = f"Flagged Phishing ({prob_phishing * 100:.1f}% phishing probability)"
        ml_detail = ml_note

    if ml_result.get("heuristic_override"):
        reason = ml_result.get("heuristic_reason", "")
        ml_note += f" [Heuristic: {reason}]"
        ml_detail += f" [Heuristic: {reason}]"

    ml_source = {
        "name": "ML Model",
        "available": True,
        "risk": ml_risk,
        "base_weight": 0.55,
        "note": ml_note,
        "status": "completed",
        "detail": ml_detail,
        "probability_legitimate": round(prob_legit, 4),
        "probability_phishing": round(prob_phishing, 4),
    }

    # 2. VirusTotal (Base Weight: 30%)
    vt_available = False
    vt_risk = None
    vt_malicious_count = 0
    vt_status = "pending" if vt_result is None else vt_result.get("status", "unavailable")
    vt_note = "Awaiting threat vendor scan..." if vt_result is None else vt_result.get("message", "VirusTotal unavailable")
    vt_detail = vt_note

    if (
        vt_result
        and vt_result.get("available", False)
        and vt_status == "completed"
        and vt_result.get("stats") is not None
        and not vt_result.get("error")
    ):
        stats = vt_result["stats"]
        m, s = stats.get("malicious", 0), stats.get("suspicious", 0)
        tot = vt_result.get("total_engines") or (m + s + stats.get("harmless", 0) + stats.get("undetected", 0))
        vt_malicious_count = m
        vt_available = True
        vt_risk = round(min(1.0, max(0.0, (m + s) / tot)), 4) if tot > 0 else 0.0
        vt_note = f"{m} vendor(s) flagged malicious ({m}/{tot})"
        vt_detail = vt_note
    elif vt_result and vt_status == "not_found":
        vt_available = True
        vt_risk = 0.20  # Unanalyzed / newly observed URLs carry slight unknown risk
        vt_note = "URL unobserved in global threat databases"
        vt_detail = vt_note

    vt_source = {
        "name": "VirusTotal",
        "available": vt_available,
        "risk": vt_risk,
        "base_weight": 0.30,
        "note": vt_note,
        "status": vt_status,
        "detail": vt_detail,
    }

    # 3. WHOIS (Base Weight: 10%)
    whois_available = False
    whois_risk = None
    whois_status = "pending" if whois_result is None else whois_result.get("status", "unavailable")
    whois_note = "Awaiting domain registration..." if whois_result is None else whois_result.get("message", "WHOIS unavailable")
    whois_detail = whois_note

    if whois_result and whois_result.get("available", False) and whois_status == "completed":
        whois_available = True
        whois_risk = whois_result.get("risk_score", 0.10)
        age_y = whois_result.get("age_years")
        age_d = whois_result.get("age_days")
        if age_y is not None:
            whois_note = f"Domain age: {age_y} years"
        elif age_d is not None:
            whois_note = f"Domain age: {age_d} days"
        else:
            whois_note = whois_result.get("message", "WHOIS record active")
        whois_detail = whois_note

    whois_source = {
        "name": "WHOIS",
        "available": whois_available,
        "risk": whois_risk,
        "base_weight": 0.10,
        "note": whois_note,
        "status": whois_status,
        "detail": whois_detail,
    }

    # 4. DNS (Base Weight: 5%)
    dns_available = False
    dns_risk = None
    dns_status = "pending" if dns_result is None else dns_result.get("status", "unavailable")
    dns_note = "Awaiting DNS record resolution..." if dns_result is None else dns_result.get("message", "DNS unavailable")
    dns_detail = dns_note

    if dns_result and dns_result.get("available", False):
        dns_available = True
        dns_risk = dns_result.get("risk_score", 0.10)
        n_ips = len(dns_result.get("ips") or dns_result.get("a_records") or [])
        dns_note = f"DNS resolved ({n_ips} IP{'s' if n_ips != 1 else ''})" if n_ips > 0 else "DNS resolution failed"
        dns_detail = dns_note

    dns_source = {
        "name": "DNS",
        "available": dns_available,
        "risk": dns_risk,
        "base_weight": 0.05,
        "note": dns_note,
        "status": dns_status,
        "detail": dns_detail,
    }

    raw_sources = [ml_source, vt_source, whois_source, dns_source]

    # Calculate Normalized Dynamic Weights
    available_sources = [s for s in raw_sources if s["available"] and s["risk"] is not None]
    total_base_weight = sum(s["base_weight"] for s in available_sources)

    combined_risk = 0.0
    processed_sources = []

    for s in raw_sources:
        s_copy = dict(s)
        if s["available"] and s["risk"] is not None and total_base_weight > 0:
            eff_weight = round(s["base_weight"] / total_base_weight, 4)
            contrib = round(s["risk"] * eff_weight, 4)
            s_copy["effective_weight"] = eff_weight
            s_copy["weight"] = eff_weight
            s_copy["risk_score"] = s["risk"]
            s_copy["risk_percentage"] = round(s["risk"] * 100, 1)
            s_copy["contribution"] = contrib
            s_copy["contribution_percentage"] = round(contrib * 100, 1)
            combined_risk += contrib
        else:
            s_copy["effective_weight"] = 0.0
            s_copy["weight"] = 0.0
            s_copy["risk_score"] = None
            s_copy["risk_percentage"] = None
            s_copy["contribution"] = 0.0
            s_copy["contribution_percentage"] = 0.0
        processed_sources.append(s_copy)

    combined_risk = round(min(1.0, max(0.0, combined_risk)), 4)

    # Escalation Overrides (only escalate toward suspicious/phishing, never soften)
    overrides_applied = []
    warnings = []

    if vt_malicious_count >= 3:
        if combined_risk < 0.92:
            combined_risk = 0.92
            overrides_applied.append(f"VirusTotal Consensus ({vt_malicious_count} engines flagged malicious)")
            warnings.append(f"Security Alert: {vt_malicious_count} antivirus engines detected malware/phishing on this URL.")

    is_typo_suspected = bool(ml_result.get("typosquat", {}).get("is_typosquat")) or bool(
        ml_result.get("heuristic_override")
    )
    if is_typo_suspected:
        if combined_risk < 0.90:
            combined_risk = 0.90
            typo_reason = ml_result.get("heuristic_reason") or "Suspected brand impersonation / typosquat"
            overrides_applied.append(f"Typosquat Escalation: {typo_reason}")
            if not warnings:
                warnings.append(f"Security Warning: {typo_reason}")

    # Determine Final Holistic Verdict
    if combined_risk >= 0.50:
        final_verdict = "PHISHING"
        confidence = round(combined_risk * 100, 1)
        summary = f"High-risk indicator consensus ({confidence}% overall risk probability)."
    elif combined_risk >= 0.35:
        final_verdict = "SUSPICIOUS"
        confidence = round(combined_risk * 100, 1)
        summary = f"Elevated anomalies detected across intelligence signals ({confidence}% risk probability)."
    else:
        final_verdict = "LEGITIMATE"
        confidence = round((1.0 - combined_risk) * 100, 1)
        summary = f"Signals corroborate legitimate domain status ({confidence}% confidence)."

    return {
        "verdict": final_verdict,
        "risk_score": combined_risk,
        "risk_percentage": round(combined_risk * 100, 1),
        "confidence": confidence,
        "summary": summary,
        "sources": processed_sources,
        "score": combined_risk,
        "label": final_verdict,
        "overrides_applied": overrides_applied,
        "warnings": warnings,
    }


def compute_holistic(
    ml_proba_phish: float,
    typosquat_suspected: bool,
    vt_info: Optional[dict[str, Any]] = None,
    whois_info: Optional[dict[str, Any]] = None,
    dns_info: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Compatibility wrapper matching phishing-detector interface."""
    dummy_ml = {
        "is_phishing": ml_proba_phish >= 0.5,
        "confidence": round((ml_proba_phish if ml_proba_phish >= 0.5 else 1.0 - ml_proba_phish) * 100, 2),
        "probability_phishing": ml_proba_phish,
        "probability_legitimate": 1.0 - ml_proba_phish,
        "heuristic_override": typosquat_suspected,
        "heuristic_reason": "Brand typosquatting suspected" if typosquat_suspected else None,
        "typosquat": {"is_typosquat": typosquat_suspected},
    }
    return calculate_holistic_verdict(dummy_ml, vt_info, whois_info, dns_info)

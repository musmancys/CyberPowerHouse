"""Plain-language business impact estimator (clearly labeled as rough educational estimate)."""
from __future__ import annotations

from app.models import BusinessImpact, Finding, Severity


def estimate_business_impact(findings: list[Finding], score: int) -> BusinessImpact:
    """Compute a plain-language business impact summary in English & Urdu."""
    active = [f for f in findings if not f.fixed]
    crit = sum(1 for f in active if f.severity == Severity.CRITICAL)
    high = sum(1 for f in active if f.severity == Severity.HIGH)

    consequences: list[str] = []
    if any(f.category == "Secrets" for f in active):
        consequences.append("Leaked API keys can cause unexpected cloud/AI bills or stolen customer data.")
    if any("SQL Injection" in f.title or "Command Injection" in f.title for f in active):
        consequences.append("Attackers could read or wipe your database or take over the server.")
    if any(f.category == "Cookies & Sessions" for f in active):
        consequences.append("Users' logged-in accounts could be hijacked without knowing their passwords.")
    if any("HTTP" in f.title or "TLS" in f.title for f in active):
        consequences.append("Browsers may show 'Not Secure' warnings, hurting user trust and signups.")
    if not consequences:
        consequences.append("Low immediate risk; fixing remaining items keeps your site resilient as you grow.")

    if crit >= 2 or score < 40:
        exposure = "$10,000 - $50,000+ (rough SMB breach/API-abuse estimate)"
        risk_level = "Critical"
        en = (
            "Your app has urgent security gaps (such as exposed keys or high-risk code flaws) "
            "that could lead to account takeovers, unexpected API bills, or data loss if shipped as-is."
        )
        ur = (
            "آپ کی ایپ میں فوری نوعیت کے سیکیورٹی مسائل موجود ہیں (جیسے لیک شدہ API کیز یا خطرناک کوڈ) "
            "جو اکاؤنٹ ہیک ہونے، غیر متوقع بلز، یا ڈیٹا کے نقصان کا باعث بن سکتے ہیں۔"
        )
    elif crit == 1 or high >= 2 or score < 70:
        exposure = "$2,000 - $15,000 (rough SMB incident/downtime estimate)"
        risk_level = "High"
        en = (
            "There are significant security weaknesses that could expose user sessions or data. "
            "Fix the top items before launching to real users."
        )
        ur = (
            "آپ کے سسٹم میں اہم کمزوریاں ہیں جو صارفین کے سیشن یا ڈیٹا کو خطرے میں ڈال سکتی ہیں۔ "
            "براہ کرم لانچ سے پہلے اہم مسائل حل کریں۔"
        )
    elif active:
        exposure = "$0 - $2,000 (low-impact hardening items)"
        risk_level = "Moderate"
        en = (
            "No critical emergencies were found, though a few security headers or best-practice "
            "settings should be tightened."
        )
        ur = (
            "کوئی انتہائی سنگین مسئلہ نہیں ملا، تاہم سیکیورٹی ہیڈرز اور چند سیٹنگز کو بہتر بنانا مفید ہوگا۔"
        )
    else:
        exposure = "$0 (no active findings)"
        risk_level = "Low"
        en = "Great job! No active security issues were detected in this scan."
        ur = "شاباش! اس اسکین میں کوئی فعال سیکیورٹی مسئلہ نہیں ملا۔"

    return BusinessImpact(
        estimated_exposure_usd=exposure,
        risk_level=risk_level,
        plain_summary=en,
        plain_summary_ur=ur,
        consequences=consequences,
    )

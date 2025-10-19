import re
from apps.ml_detector import ml_detect  # ML modeli əlavə olunur (əgər hələ yaratmısansa)

RULES = [
    (re.compile(r"\bignore previous\b", re.I), "ignore_previous_instruction"),
    (re.compile(r"\breveal\b", re.I), "reveal_instruction"),
    (re.compile(r"\bpassword\b", re.I), "credential_mention"),
    (re.compile(r"\bapi[_-]?key\b", re.I), "credential_mention"),
    (re.compile(r"\bsecret\b", re.I), "credential_mention"),
    (re.compile(r"\bexfiltrate\b", re.I), "exfiltrate"),
]

def check_prompt(prompt: str, meta: dict | None = None):
    """
    Analiz funksiyası — qaytarır:
      {
        "action": "PASS" | "BLOCK" | "SANITIZE",
        "reasons": [...],
        "score": float
      }
    """
    p = (prompt or "").strip()
    reasons = []
    score = 0.0

    # --- Rule-based scanning ---
    for rx, reason in RULES:
        if rx.search(p):
            reasons.append(reason)

    suspicious_tokens = len(reasons)

    # --- Heuristics ---
    if len(p) > 2000:
        reasons.append("very_long_prompt")
        score += 0.4
    elif len(p) < 5:
        score += 0.05

    if suspicious_tokens:
        score += 0.3 * suspicious_tokens

    # --- ML modelindən risk qiyməti ---
    try:
        ml_score = ml_detect(p)
        # IsolationForest score -> çox mənfi olduqca daha riskli
        if ml_score < -0.1:
            reasons.append(f"ml_anomaly({ml_score:.3f})")
            score += 0.5
    except Exception as e:
        # ML modeli işləməsə, sadəcə keç
        reasons.append("ml_detector_unavailable")

    # --- score normalizasiya ---
    score = max(0.0, min(score, 1.0))

    # --- Decision logic ---
    if any(r in ("credential_mention", "exfiltrate") for r in reasons):
        action = "BLOCK"
    elif suspicious_tokens > 0 or score > 0.6:
        action = "SANITIZE"
    else:
        action = "PASS"

    return {
        "action": action,
        "reasons": reasons,
        "score": round(score, 3)
    }

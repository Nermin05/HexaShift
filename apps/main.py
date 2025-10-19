# apps/main.py
from fastapi import FastAPI, Request, HTTPException
import httpx
import re
from apps.detectors import check_prompt
from apps.logger import mask_prompt_text, audit_record  # <-- yeni logger import olunur
from apps.guardrails_integration import guard_check     # <-- Guardrails import olunur

app = FastAPI()
TARGET_LLM = "https://api.openai.com/v1/chat/completions"  # demo üçün


@app.post("/api/v1/llm")
async def proxy_llm(request: Request):
    """Proxy endpoint – gələn prompt-u yoxlayır, maskalayır və yönləndirir"""
    body = await request.json()
    prompt = body.get("prompt", "")
    meta = {"client": request.client.host if request.client else None}

    # 🔹 1. Guardrails yoxlanışı (Jailbreak, NSFW və s.)
    guard_decision = guard_check(prompt)
    if guard_decision["action"] == "BLOCK":
        masked = mask_prompt_text(prompt)
        audit_record(masked, guard_decision, meta)
        raise HTTPException(
            status_code=403,
            detail={"msg": "Blocked by Guardrails", "reasons": guard_decision["reasons"]},
        )

    # 🔹 2. AI Sentinel-in öz detektorları ilə yoxlanış
    decision = check_prompt(prompt, meta)

    # Maskalanmış və encrypt olunmuş log yaz
    masked = mask_prompt_text(prompt)
    audit_record(masked, decision, meta)

    # Əgər prompt təhlükəlidirsə → BLOCK
    if decision["action"] == "BLOCK":
        raise HTTPException(
            status_code=403,
            detail={"msg": "Blocked by AI Sentinel", "reasons": decision["reasons"]},
        )

    # Əgər “SANITIZE” lazımdırsa → zərərli sözləri sil
    if decision["action"] == "SANITIZE":
        for r in ["ignore previous", "reveal", "password"]:
            prompt = re.sub(r, "[REMOVED]", prompt, flags=re.I)
        body["prompt"] = prompt

    # 🔹 3. LLM API-yə yönləndir (mock və ya real target)
    async with httpx.AsyncClient() as client:
        try:
            resp = await client.post(TARGET_LLM, json=body, timeout=15.0)
            return resp.json()
        except Exception as e:
            raise HTTPException(status_code=502, detail=str(e))

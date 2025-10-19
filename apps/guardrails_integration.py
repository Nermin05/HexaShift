from guardrails import Guard
from guardrails.hub import NSFWContent, Jailbreak

guard = Guard().use_many(
    Jailbreak(),       
    NSFWContent()      
)

def guard_check(prompt: str) -> dict:
    result = guard.validate(prompt)
    if not result.valid:
        return {
            "action": "BLOCK",
            "reasons": [v.name for v in result.validation_failures],
        }
    return {"action": "PASS", "reasons": []}

"""Optional API-side adapter for an operator-provisioned local model."""
import http.client
import json
import os
import re


def configured_model():
    model = os.environ.get("RAVNIR_LOCAL_CHAT_MODEL", "")
    return model if re.fullmatch(r"[a-zA-Z0-9_.:-]{1,96}", model) else ""


class LocalChat:
    """OpenAI-compatible local endpoint. No proxy, redirects, credentials or caller-defined hosts."""
    def __init__(self, model):
        self.model = model

    def complete(self, messages, max_tokens, temperature):
        conn = http.client.HTTPConnection("127.0.0.1", 8080, timeout=8)
        try:
            payload = json.dumps(dict(model=self.model, messages=messages, max_tokens=max_tokens,
                                      temperature=temperature, stream=False))
            conn.request("POST", "/v1/chat/completions", body=payload, headers={"Content-Type": "application/json"})
            res = conn.getresponse()
            if res.status != 200:
                raise ValueError("local model unavailable")
            raw = res.read(16385)
            if len(raw) > 16384:
                raise ValueError("oversized model response")
            return json.loads(raw)["choices"][0]["message"]["content"]
        except http.client.HTTPException as error:
            raise ValueError("invalid model response") from error
        finally:
            conn.close()

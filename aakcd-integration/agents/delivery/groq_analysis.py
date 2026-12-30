"""Optional Groq (cloud) analysis for the Delivery Agent.

Same contract as the local Ollama analysis: the same system prompt, input
limits, reply checks and alert caps (an AI finding is at most MEDIUM / low
confidence, and AI never removes a rule alert). Only the transport differs.

Unlike Ollama, this sends the bounded event sample (attachment name, subject,
up to 6,000 characters of body, URL) to Groq's servers. Use Ollama when that
content must stay on the machine.

    DELIVERY_AI_ENABLED=true
    DELIVERY_AI_PROVIDER=groq
    GROQ_API_KEY=...                      # the same key the installation agent uses
    DELIVERY_GROQ_MODEL=openai/gpt-oss-20b  # optional
"""
import json
import os
import urllib.error
import urllib.request

from agents.delivery.ollama_analysis import (
    MAX_RESPONSE_BYTES, SYSTEM_PROMPT, InvalidResponse, OllamaAnalysis, ProviderHTTPError,
)

GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
DEFAULT_MODEL = "openai/gpt-oss-20b"
JSON_SHAPE = ('Reply with only a JSON object: {"suspicious": true or false, '
              '"reason": "...", "category": "phishing" | "attachment" | "link" | "none"}')


class GroqAnalysis(OllamaAnalysis):
    label = "Groq"
    detector = "cloud_ai"

    def __init__(self):
        super().__init__()
        from shared.env import load_env
        load_env()
        self.api_key = (os.environ.get("DELIVERY_GROQ_API_KEY", "").strip()
                         or os.environ.get("GROQ_API_KEY", "").strip())
        self.model = os.environ.get("DELIVERY_GROQ_MODEL", "").strip() or DEFAULT_MODEL
        if not self.api_key:
            self.available = False
            self.last_error = "no_api_key"

    def _complete(self, sample):
        if not self.api_key:
            raise ProviderHTTPError("no_key")
        body = json.dumps({
            "model": self.model,
            "temperature": 0,
            "max_completion_tokens": 400,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT + "\n" + JSON_SHAPE},
                {"role": "user", "content": json.dumps(sample)},
            ],
        }).encode("utf-8")
        request = urllib.request.Request(GROQ_URL, data=body, method="POST", headers={
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "aakcd-delivery-agent/1.0",
        })
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as error:
            raise ProviderHTTPError(error.code) from None
        if len(raw) > MAX_RESPONSE_BYTES:
            raise InvalidResponse("response_too_large")
        result = json.loads(raw)
        choice = (result.get("choices") or [{}])[0]
        if choice.get("finish_reason") == "length":
            raise InvalidResponse("output_truncated")
        content = (choice.get("message") or {}).get("content")
        if not isinstance(content, str) or not content.strip():
            raise InvalidResponse("incomplete_response")
        return content

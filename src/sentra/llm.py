"""Optional LLM polish for the Reporter agent.

Configured purely by environment variables, never required:
  SENTRA_LLM_API_KEY   API key for an OpenAI-compatible chat endpoint
  SENTRA_LLM_BASE_URL  default https://api.openai.com/v1
  SENTRA_LLM_MODEL     default gpt-4o-mini

The LLM may only rewrite the deterministic summary. Its output is accepted
only if it is short plain text that still contains the incident id and the
risk score, so a hallucinating model cannot invent a different verdict.
Any failure returns None and the template report is used (fallback).
"""

import json
import os
import urllib.request

LLM_STEP_TIMEOUT_S = 20


class LLMClient:
    def __init__(self, api_key=None, base_url=None, model=None, opener=None):
        self.api_key = api_key or os.environ.get("SENTRA_LLM_API_KEY", "")
        self.base_url = (base_url or os.environ.get(
            "SENTRA_LLM_BASE_URL", "https://api.openai.com/v1")).rstrip("/")
        self.model = model or os.environ.get("SENTRA_LLM_MODEL", "gpt-4o-mini")
        self._opener = opener or urllib.request.urlopen

    @classmethod
    def from_env(cls):
        """Return a client only when an API key is configured."""
        client = cls()
        return client if client.api_key else None

    def polish(self, summary, incident):
        """Return a validated rewrite, or None to keep the template."""
        if not self.api_key:
            return None
        prompt = (
            "Rewrite this SOC incident summary in clear professional "
            "English in at most 3 sentences. Keep the incident id and the "
            "risk score exactly as given. Do not add facts.\n\n" + summary)
        body = json.dumps({
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.2,
        }).encode()
        request = urllib.request.Request(
            self.base_url + "/chat/completions", data=body,
            headers={"Content-Type": "application/json",
                     "Authorization": f"Bearer {self.api_key}"})
        try:
            with self._opener(request, timeout=LLM_STEP_TIMEOUT_S) as resp:
                data = json.loads(resp.read().decode())
            text = data["choices"][0]["message"]["content"].strip()
        except Exception:
            return None
        if not text or len(text) > 800:
            return None
        if incident.id not in text or str(incident.risk_score) not in text:
            return None
        return text

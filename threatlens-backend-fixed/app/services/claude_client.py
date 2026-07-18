# backend/app/services/claude_client.py
"""
Shared plumbing for ThreatLens's scoped chat features (explain_service,
report_chat_service, and any future ones). Each feature supplies its own
system prompt defining exactly what it's allowed to see and talk about;
this module only handles the mechanics of the API call itself (model
selection, history sanitization, error handling), so that behavior stays
consistent across features instead of drifting apart as they're copy-pasted.

Uses Groq (https://console.groq.com) as the LLM provider -- it has a free
tier that doesn't require a credit card, and serves fast open-weight models
(Llama 3.3, etc.) through an OpenAI-style chat-completions API. The module
name and function names are kept as `claude_client.py` / `call_claude` for
backward compatibility with the rest of the codebase; nothing outside this
file needs to change to use a different provider or model later.
"""
import logging
import os
from typing import List, Optional

from dotenv import load_dotenv
from groq import AsyncGroq, APIError

load_dotenv()
logger = logging.getLogger("threatlens")

# Free, fast, and solid quality for scoped Q&A like this. Swap via .env
# (GROQ_MODEL) without touching code if you want a different model --
# see https://console.groq.com/docs/models for the current free list.
GROQ_MODEL = os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")
MAX_HISTORY_TURNS = 10

_client: Optional[AsyncGroq] = None


class ClaudeServiceError(RuntimeError):
    """Raised when a scoped chat feature can't produce an answer (missing
    API key, upstream API failure, etc.) -- routers map this to a 502."""


def get_client() -> AsyncGroq:
    global _client
    if _client is None:
        api_key = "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"
        if not api_key:
            raise ClaudeServiceError(
                "GROQ_API_KEY is not set. Add it to your .env file to enable this feature. "
                "Get a free key at https://console.groq.com/keys"
            )
        _client = AsyncGroq(api_key=api_key)
    return _client


def sanitize_history(history: List[dict]) -> List[dict]:
    """Keeps only well-formed user/assistant turns, and caps length so
    context can't grow unbounded or be used to smuggle in other roles."""
    clean = []
    for turn in history[-MAX_HISTORY_TURNS:]:
        role = turn.get("role")
        content = (turn.get("content") or "").strip()
        if role in ("user", "assistant") and content:
            clean.append({"role": role, "content": content})
    return clean


async def call_claude(
    system_prompt: str,
    question: Optional[str],
    history: List[dict],
    default_question: str,
) -> str:
    client = get_client()
    messages = [{"role": "system", "content": system_prompt}]
    messages.extend(sanitize_history(history))
    user_message = question.strip() if question and question.strip() else default_question
    messages.append({"role": "user", "content": user_message})

    try:
        response = await client.chat.completions.create(
            model=GROQ_MODEL,
            max_tokens=700,
            messages=messages,
        )
    except APIError as exc:
        logger.error("Groq API call failed: %s", exc)
        raise ClaudeServiceError(f"The assistant service failed: {exc}") from exc

    return (response.choices[0].message.content or "").strip()

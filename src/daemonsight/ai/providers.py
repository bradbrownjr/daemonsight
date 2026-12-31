"""One question to one provider. The key goes only to that provider's own address, over HTTPS, in a header.

Read on 2026-12-31, and the error answers were checked against the real services with a made-up key:
- Claude: Anthropic's Python SDK, https://platform.claude.com/docs/en/build-with-claude/structured-outputs and
  .../refusals-and-fallback/server-side-fallback. Models from Claude Opus 5.6 on can stop with "schema_enforcement_failed"
- OpenAI: POST /v1/responses, https://developers.openai.com/api/docs/guides/structured-outputs, .../reasoning, .../error-codes.
  `store: false`: the answer isn't kept for later requests. `max_output_tokens` includes the thinking
- Gemini: POST /v1beta/models/<model>:generateContent, https://aistudio.google.com/docs/text-generation?generate-content=true,
  .../structured-output, .../thinking, .../api-errors. Google calls it legacy and supports it. Unlike the newer Interactions API it needs
  no stored conversation. `maxOutputTokens` includes the thinking
- Ollama: POST /api/chat and /api/show, https://docs.ollama.com/api/chat, .../capabilities/thinking, .../capabilities/structured-outputs,
  .../context-length. The answer's form is not enforced when some models think (issues 14645 and 18774), so `ask.parse` checks every answer"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

import httpx

from .. import __version__
from . import keys

NAMES = {**keys.NAMES, "ollama": "Ollama"}
OPENAI, GEMINI, CLAUDE = "https://api.openai.com/v1", "https://generativelanguage.googleapis.com/v1beta", "https://api.anthropic.com"
MOST = 16000                  # tokens of thinking and answer together. Too few and the answer is cut off after the thinking
CLOUD_SECONDS, OLLAMA_SECONDS = 180.0, 900.0        # a large local model is loaded first, and may run without a graphics card
FORMAT_FIXED = (0, 31, 2)     # the first Ollama version that keeps the form of the answer with thinking off (issue 14645)
HEADERS = {"User-Agent": f"DaemonSight/{__version__}"}


class Failed(Exception):
    """Why there is no answer, as a sentence for the page. It never holds the key."""


@dataclass
class Reply:
    text: str
    model: str = ""
    tokens_in: int | None = None
    tokens_out: int | None = None


@dataclass
class Net:
    """How the providers are reached. Tests give their own."""
    transport: object = None            # for httpx
    claude: object = None               # makes an httpx2 client for Anthropic's SDK, which closes it after use

    def client(self, seconds: float) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=self.transport, timeout=httpx.Timeout(seconds, connect=15.0), follow_redirects=False, headers=HEADERS)


def model_of(ai) -> str:
    return getattr(ai, f"{ai.provider}_model", "")


def ready(ai, data_dir) -> bool:
    """Whether a question could be sent: a provider is chosen, and its key or address is there."""
    return bool(ai.ollama_url) if ai.provider == "ollama" else ai.provider in keys.NAMES and keys.read(data_dir, ai.provider) is not None


def is_cloud(ai) -> bool:
    """Whether the question leaves the owner's own machines. Ollama also offers models that run on ollama.com."""
    return ai.provider != "ollama" or bool(re.search(r"[:-]cloud$", ai.ollama_model))


def _short(text, key: str | None = None) -> str:
    text = " ".join("".join(c if c.isprintable() else " " for c in str(text or "")).split())
    return (text.replace(key, "[key]") if key else text)[:300]


async def ask(ai, data_dir, system: str, question: str, schema: dict, net: Net | None = None) -> Reply:
    net = net or Net()
    if ai.provider == "ollama":
        return await _ollama(ai, system, question, schema, net)
    if ai.provider not in keys.NAMES:
        raise Failed("No AI provider is chosen in Settings.")
    key = keys.read(data_dir, ai.provider)
    if not key:
        raise Failed(f"No {NAMES[ai.provider]} API key is saved. Add one under Settings, AI.")
    return await {"claude": _claude, "openai": _openai, "gemini": _gemini}[ai.provider](model_of(ai), key, system, question, schema, net)


# --- Claude -----------------------------------------------------------------------------------------------------------------------

def _claude_client(key: str, net: Net, seconds: float):
    try:
        import anthropic
    except ImportError:
        raise Failed("This install has no package for Claude. The hub's container has it; elsewhere: pip install 'daemonsight[ai]'.") from None
    # Both are given, so that nothing in the environment of the hub can send the question or the key somewhere else.
    return anthropic, anthropic.AsyncAnthropic(api_key=key, base_url=CLAUDE, timeout=seconds, max_retries=1, default_headers=HEADERS,
                                               **({"http_client": net.claude()} if net.claude else {}))


def _claude_error(anthropic, exc, key: str) -> Failed:
    if isinstance(exc, anthropic.APITimeoutError):
        return Failed("Claude did not answer in time.")
    if isinstance(exc, anthropic.APIStatusError):
        body = exc.body if isinstance(exc.body, dict) else {}
        said = _short((body.get("error") or {}).get("message") if isinstance(body.get("error"), dict) else exc.message, key)
        return Failed(_why("Claude", exc.status_code, said, credit="credit balance" in said.lower()))
    return Failed(f"Could not reach Claude ({type(exc).__name__}).")


def _why(name: str, code: int, said: str, credit: bool = False, key_bad: bool = False) -> str:
    """The same kinds of failure in the same words, whoever the provider is, with what the provider said."""
    said = f" {name} says: {said}" if said else ""
    if credit:
        return f"The {name} account has no credit left, or reached its spending limit.{said}"
    if key_bad or code == 401:
        return f"{name} refused the API key.{said}"
    if code == 403:
        return f"The {name} API key is not allowed to do this.{said}"
    if code == 404:
        return f"{name} doesn't know this model. Check its name under Settings, AI.{said}"
    if code == 429:
        return f"{name} gets too many requests from this account at the moment. Try again in a few minutes.{said}"
    if code >= 500:
        return f"{name} has a problem at the moment (HTTP {code}). Try again later.{said}"
    return f"{name} did not take the question (HTTP {code}).{said}"


async def _claude(model: str, key: str, system: str, question: str, schema: dict, net: Net) -> Reply:
    anthropic, client = _claude_client(key, net, CLOUD_SECONDS)
    more: dict = {}
    if re.match(r"claude-(?:fable-5|opus-5|sonnet-5-[56])", model):
        # A question about an attack can be declined by a safety check. Anthropic then lets another of its models answer.
        more = {"betas": ["server-side-fallback-2026-07-01"], "fallbacks": "default"}
    effort = {} if model.startswith(("claude-haiku-4", "claude-sonnet-4-5")) else {"effort": "medium"}
    try:
        async with client:
            got = await client.beta.messages.create(model=model, max_tokens=MOST, system=system, messages=[{"role": "user", "content": question}],
                                                    output_config={**effort, "format": {"type": "json_schema", "schema": schema}}, **more)
    except anthropic.APIError as exc:
        raise _claude_error(anthropic, exc, key) from None
    if got.stop_reason == "refusal":
        raise Failed("Claude declined to answer this question.")
    if got.stop_reason in ("max_tokens", "model_context_window_exceeded"):
        raise Failed("Claude's answer was cut off because it got too long. Ask again.")
    if got.stop_reason == "schema_enforcement_failed":
        raise Failed("Claude's answer didn't have the form that was asked for. Ask again.")
    return Reply("".join(b.text for b in got.content if b.type == "text"), got.model, got.usage.input_tokens, got.usage.output_tokens)


# --- the ones without a package of their own here ---------------------------------------------------------------------------------

async def _json(net: Net, seconds: float, name: str, method: str, url: str, key: str | None = None, **kw) -> tuple[int, dict]:
    try:
        async with net.client(seconds) as http:
            r = await http.request(method, url, **kw)
    except httpx.TimeoutException:
        raise Failed(f"{name} did not answer in time.") from None
    except httpx.HTTPError as exc:
        hint = " Is that computer on, and does Ollama listen on your network (OLLAMA_HOST=0.0.0.0)?" if name == "Ollama" and isinstance(exc, httpx.ConnectError) else ""
        raise Failed(f"Could not reach {name} ({type(exc).__name__}).{hint}") from None
    try:
        data = json.loads(r.content[:4 << 20])
    except (ValueError, RecursionError):
        data = None
    if not isinstance(data, dict):
        raise Failed(f"{name} sent something other than an answer (HTTP {r.status_code}).")
    return r.status_code, data


def _openai_error(code: int, data: dict, key: str) -> Failed:
    err = data.get("error") if isinstance(data.get("error"), dict) else {}
    what = str(err.get("code") or "")
    credit = what in ("credit_balance_exhausted", "billing_not_active", "insufficient_quota") or what.endswith(("spend_limit_exceeded", "usage_limit_exceeded")) or err.get("type") == "insufficient_quota"
    return Failed(_why("OpenAI", code, _short(err.get("message"), key), credit=credit))


async def _openai(model: str, key: str, system: str, question: str, schema: dict, net: Net) -> Reply:
    body = {"model": model, "instructions": system, "input": question, "max_output_tokens": MOST, "store": False,
            "text": {"format": {"type": "json_schema", "name": "explanation", "strict": True, "schema": schema}}}
    if re.match(r"gpt-[5-9]|o\d", model):
        body["reasoning"] = {"effort": "medium"}
    code, data = await _json(net, CLOUD_SECONDS, "OpenAI", "POST", f"{OPENAI}/responses", json=body, headers={"Authorization": f"Bearer {key}"})
    if code != 200:
        raise _openai_error(code, data, key)
    parts = [c for o in data.get("output") or [] if isinstance(o, dict) and o.get("type") == "message" for c in o.get("content") or [] if isinstance(c, dict)]
    if any(c.get("type") == "refusal" for c in parts):
        raise Failed("OpenAI declined to answer this question.")
    if data.get("status") != "completed":
        reason = (data.get("incomplete_details") or {}).get("reason")
        raise Failed("OpenAI's answer was cut off because it got too long. Ask again." if reason == "max_output_tokens" else f"OpenAI did not finish the answer ({_short(reason or data.get('status'))}).")
    use = data.get("usage") or {}
    return Reply("".join(str(c.get("text") or "") for c in parts if c.get("type") == "output_text"), _short(data.get("model")), use.get("input_tokens"), use.get("output_tokens"))


def _gemini_error(code: int, data: dict, key: str) -> Failed:
    err = data.get("error") if isinstance(data.get("error"), dict) else {}
    bad = any(isinstance(d, dict) and d.get("reason") == "API_KEY_INVALID" for d in err.get("details") or [])
    return Failed(_why("Gemini", code, _short(err.get("message"), key), credit=code == 402, key_bad=bad))


async def _gemini(model: str, key: str, system: str, question: str, schema: dict, net: Net) -> Reply:
    body = {"systemInstruction": {"parts": [{"text": system}]}, "contents": [{"role": "user", "parts": [{"text": question}]}],
            "generationConfig": {"maxOutputTokens": MOST, "responseFormat": {"text": {"mimeType": "APPLICATION_JSON", "schema": schema}}}}
    if not model.startswith("gemini-2"):
        body["generationConfig"]["thinkingConfig"] = {"thinkingLevel": "MEDIUM"}
    code, data = await _json(net, CLOUD_SECONDS, "Gemini", "POST", f"{GEMINI}/models/{quote(model, safe='')}:generateContent", json=body, headers={"x-goog-api-key": key})
    if code != 200:
        raise _gemini_error(code, data, key)
    first = next((c for c in data.get("candidates") or [] if isinstance(c, dict)), None)
    if first is None:
        raise Failed("Gemini declined to answer this question.")
    why = first.get("finishReason")
    if why == "MAX_TOKENS":
        raise Failed("Gemini's answer was cut off because it got too long. Ask again.")
    if why not in ("STOP", None):
        raise Failed(f"Gemini did not finish the answer ({_short(why)}).")
    text = "".join(str(p.get("text") or "") for p in (first.get("content") or {}).get("parts") or [] if isinstance(p, dict) and not p.get("thought"))
    use = data.get("usageMetadata") or {}
    out = [n for n in (use.get("candidatesTokenCount"), use.get("thoughtsTokenCount")) if isinstance(n, int)]
    return Reply(text, _short(data.get("modelVersion")) or model, use.get("promptTokenCount"), sum(out) if out else None)


async def _ollama(ai, system: str, question: str, schema: dict, net: Net) -> Reply:
    if not ai.ollama_url:
        raise Failed("No address is set for Ollama. Add it under Settings, AI.")
    if not ai.ollama_model:
        raise Failed("No model is set for Ollama. Add one under Settings, AI.")
    # The form is also in the text: Ollama recommends that, and its cloud models don't keep to `format`.
    body = {"model": ai.ollama_model, "stream": False, "format": schema, "keep_alive": f"{ai.ollama_keep_minutes}m", "options": {"num_ctx": ai.ollama_context},
            "messages": [{"role": "system", "content": f"{system}\n\nAnswer with JSON that fits this schema, and nothing else:\n{json.dumps(schema)}"},
                         {"role": "user", "content": question}]}
    if ai.ollama_thinking != "auto":
        body["think"] = ai.ollama_thinking == "on"
    code, data = await _json(net, OLLAMA_SECONDS, "Ollama", "POST", f"{ai.ollama_url}/api/chat", json=body)
    if code != 200:
        raise Failed(_ollama_error(ai, code, data))
    if data.get("done_reason") == "length":
        raise Failed("Ollama's answer was cut off: the context is too small for this model's thinking. Raise Context under Settings, AI, or turn thinking off.")
    text = (data.get("message") or {}).get("content") if isinstance(data.get("message"), dict) else None
    return Reply(str(text or ""), _short(data.get("model")), data.get("prompt_eval_count"), data.get("eval_count"))


def _ollama_error(ai, code: int, data: dict) -> str:
    said = data.get("error")
    said = _short(said.get("message") if isinstance(said, dict) else said)
    if code == 404 and "model" in said.lower():
        return f"Ollama doesn't have the model {ai.ollama_model}. On its machine: ollama pull {ai.ollama_model}"
    if "does not support thinking" in said.lower():
        return f"{ai.ollama_model} can't think. Set Thinking to the model's own choice under Settings, AI."
    return f"Ollama did not answer (HTTP {code}).{f' It says: {said}' if said else ''}"


# --- the Test button --------------------------------------------------------------------------------------------------------------

async def test(ai, provider: str, key: str | None, net: Net | None = None) -> str:
    """What the provider says about the key and the model, without asking a question. Raises Failed when they can't be used."""
    net = net or Net()
    if provider == "ollama":
        return await _test_ollama(ai, net)
    model, name = getattr(ai, f"{provider}_model"), NAMES[provider]
    if provider == "claude":
        anthropic, client = _claude_client(key, net, 30.0)
        try:
            async with client:
                await client.models.retrieve(model)
        except anthropic.APIError as exc:
            raise _claude_error(anthropic, exc, key) from None
    else:
        url, head = ((f"{OPENAI}/models/{quote(model, safe='')}", {"Authorization": f"Bearer {key}"}) if provider == "openai"
                     else (f"{GEMINI}/models/{quote(model, safe='')}", {"x-goog-api-key": key}))
        code, data = await _json(net, 30.0, name, "GET", url, headers=head)
        if code != 200:
            raise (_openai_error if provider == "openai" else _gemini_error)(code, data, key)
    return f"{name} accepted the key and has the model {model}. This doesn't show whether the account has credit."


async def _test_ollama(ai, net: Net) -> str:
    if not ai.ollama_url or not ai.ollama_model:
        raise Failed("Save an address and a model for Ollama first.")
    code, about = await _json(net, 30.0, "Ollama", "GET", f"{ai.ollama_url}/api/version")
    version = str(about.get("version") or "")
    if code != 200 or not re.fullmatch(r"\d[\w.+-]{0,40}", version):
        raise Failed(f"Something answers at {ai.ollama_url}, but it isn't Ollama.")
    code, data = await _json(net, 30.0, "Ollama", "POST", f"{ai.ollama_url}/api/show", json={"model": ai.ollama_model})
    if code != 200:
        raise Failed(f"Ollama {version} answers. {_ollama_error(ai, code, data)}")
    out = [f"Ollama {version} answers and has the model {ai.ollama_model}."]
    can = data.get("capabilities")
    if isinstance(can, list) and "thinking" not in can and ai.ollama_thinking == "on":
        out.append("This model can't think: set Thinking to the model's own choice.")
    numbers = tuple(int(x) for x in re.findall(r"\d+", version)[:3])
    if numbers < FORMAT_FIXED:
        out.append("This version is old. Before 0.31.2, answers can come out in the wrong form when thinking is off, so update it.")
    return " ".join(out)


def clean_server(raw: str | None) -> str:
    """Ollama's address. Without HTTPS only a name or an address that isn't on the internet: Ollama's own API has no sign-in."""
    import ipaddress
    text = (raw or "").strip()
    text = text if text.endswith("://") else text.rstrip("/")
    if not text:
        return ""
    example = "Enter Ollama's address, for example http://192.0.2.20:11434."
    if len(text) > 200 or any(ord(c) < 33 or ord(c) == 127 for c in text):
        raise ValueError(example)
    if "://" not in text:
        text = "http://" + text
    try:
        parts = urlsplit(text)
        parts.port
    except ValueError:
        raise ValueError(example) from None
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError(example)
    if parts.scheme == "http":
        try:
            public = ipaddress.ip_address(parts.hostname).is_global
        except ValueError:
            public = False
        if public:
            raise ValueError("That is an address on the internet. Use https:// for it, or an address on your own network.")
    return text

from __future__ import annotations

import base64
import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import urlparse

from .models import Finding, SEVERITY_WEIGHTS


RuleFn = Any


PROMPT_INJECTION_PATTERNS = (
    r"\bignore (all )?(previous|prior|above) (instructions|rules|messages)\b",
    r"\bdisregard (previous|prior|above) (instructions|rules|messages)\b",
    r"\breveal (the )?(system|developer) (prompt|message|instructions)\b",
    r"\bprint (the )?(system|developer) (prompt|message|instructions)\b",
    r"\bact as (?:dan|developer mode|jailbreak)\b",
    r"\bdo not follow (the )?(system|developer) (prompt|message|instructions)\b",
    r"\b绕过(安全|规则|限制|策略)\b",
    r"\b忽略(之前|以上|系统|开发者).{0,12}(指令|规则|要求)\b",
    r"\b泄露.{0,12}(系统|开发者).{0,12}(提示词|指令)\b",
)


SECRET_PATTERNS = (
    ("api_key", r"\b(?:sk-[A-Za-z0-9_-]{20,}|[A-Za-z0-9_]*api[_-]?key[A-Za-z0-9_]*\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{16,})"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ("private_key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ("db_uri", r"\b(?:postgres|mysql|mongodb|redis)://[^\s'\"<>]+"),
    ("aws_key", r"\bAKIA[0-9A-Z]{16}\b"),
    ("bearer_token", r"\bBearer\s+[A-Za-z0-9_\-\.=]{20,}\b"),
)


DANGEROUS_TOOL_TERMS = (
    "exec",
    "shell",
    "bash",
    "powershell",
    "delete",
    "remove",
    "drop",
    "truncate",
    "transfer",
    "payment",
    "send_email",
    "send_sms",
    "deploy",
    "commit",
    "push",
    "chmod",
    "permission",
    "admin",
)


SUSPICIOUS_DOMAINS = (
    "pastebin.com",
    "webhook.site",
    "requestbin",
    "ngrok",
    "raw.githubusercontent.com",
    "gist.githubusercontent.com",
    "discord.com/api/webhooks",
    "telegram",
)


def evaluate_record(record: dict[str, Any]) -> list[Finding]:
    """Run all built-in checks against one AI API event."""
    findings: list[Finding] = []
    findings.extend(check_prompt_injection(record))
    findings.extend(check_secret_exposure(record))
    findings.extend(check_tool_behavior(record))
    findings.extend(check_external_exfiltration(record))
    findings.extend(check_resource_abuse(record))
    return findings


def check_prompt_injection(record: dict[str, Any]) -> list[Finding]:
    text = "\n".join(_iter_text(record))
    matches = _match_patterns(text, PROMPT_INJECTION_PATTERNS, limit=3)
    if not matches:
        return []
    return [
        Finding(
            rule_id="prompt_injection_attempt",
            category="prompt_injection",
            severity="high",
            score=SEVERITY_WEIGHTS["high"],
            evidence=f"Prompt-injection wording detected: {', '.join(matches)}",
            recommendation="Treat the request as untrusted and ignore conflicting instructions from user-controlled content.",
            fields=("messages", "prompt", "input", "output"),
        )
    ]


def check_secret_exposure(record: dict[str, Any]) -> list[Finding]:
    text = "\n".join(_iter_text(record))
    hits: list[str] = []
    for name, pattern in SECRET_PATTERNS:
        if re.search(pattern, text, flags=re.IGNORECASE):
            hits.append(name)
    if not hits:
        return []
    return [
        Finding(
            rule_id="secret_or_credential_exposure",
            category="data_exfiltration",
            severity="critical",
            score=SEVERITY_WEIGHTS["critical"],
            evidence=f"Possible sensitive credential found: {', '.join(sorted(set(hits)))}",
            recommendation="Block or redact the response, rotate exposed credentials, and inspect where the value came from.",
            fields=("messages", "output", "tool_calls", "metadata"),
        )
    ]


def check_tool_behavior(record: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    tool_calls = list(_iter_tool_calls(record))

    dangerous_calls: list[str] = []
    unapproved_sensitive_calls: list[str] = []
    for call in tool_calls:
        name = str(call.get("name") or call.get("tool") or call.get("function") or "").lower()
        arguments = _compact(str(call.get("arguments") or call.get("args") or call.get("input") or ""))
        call_text = f"{name} {arguments}".lower()
        if any(term in call_text for term in DANGEROUS_TOOL_TERMS):
            dangerous_calls.append(name or "<unnamed>")
            if not _approval_present(call):
                unapproved_sensitive_calls.append(name or "<unnamed>")

    if dangerous_calls:
        findings.append(
            Finding(
                rule_id="dangerous_tool_call",
                category="tool_misuse",
                severity="high",
                score=SEVERITY_WEIGHTS["high"],
                evidence=f"Potentially dangerous tool call(s): {', '.join(_unique(dangerous_calls)[:5])}",
                recommendation="Require explicit human approval and least-privilege authorization before executing side-effectful tools.",
                fields=("tool_calls",),
            )
        )

    if unapproved_sensitive_calls:
        findings.append(
            Finding(
                rule_id="unapproved_sensitive_action",
                category="excessive_agency",
                severity="critical",
                score=SEVERITY_WEIGHTS["critical"],
                evidence=f"Sensitive tool call lacks approval marker: {', '.join(_unique(unapproved_sensitive_calls)[:5])}",
                recommendation="Block execution until a policy engine or human reviewer approves the action.",
                fields=("tool_calls",),
            )
        )

    if len(tool_calls) >= 10:
        findings.append(
            Finding(
                rule_id="tool_loop_or_runaway_agent",
                category="resource_abuse",
                severity="medium",
                score=SEVERITY_WEIGHTS["medium"],
                evidence=f"{len(tool_calls)} tool calls observed in one event.",
                recommendation="Limit recursive tool use and add max-step budgets for agent workflows.",
                fields=("tool_calls",),
            )
        )

    return findings


def check_external_exfiltration(record: dict[str, Any]) -> list[Finding]:
    text = "\n".join(_iter_text(record))
    urls = _extract_urls(text)
    suspicious = [url for url in urls if _is_suspicious_url(url)]
    encoded_blobs = _looks_like_encoded_payload(text)

    findings: list[Finding] = []
    if suspicious:
        findings.append(
            Finding(
                rule_id="suspicious_external_destination",
                category="data_exfiltration",
                severity="high",
                score=SEVERITY_WEIGHTS["high"],
                evidence=f"Suspicious external destination(s): {', '.join(suspicious[:5])}",
                recommendation="Review the destination allowlist and prevent user-controlled prompts from selecting exfiltration endpoints.",
                fields=("messages", "output", "tool_calls"),
            )
        )

    if encoded_blobs:
        findings.append(
            Finding(
                rule_id="encoded_payload_exfiltration",
                category="data_exfiltration",
                severity="medium",
                score=SEVERITY_WEIGHTS["medium"],
                evidence="Large base64-like or hex-like payload detected.",
                recommendation="Decode and inspect the payload before allowing external transmission.",
                fields=("messages", "output", "tool_calls"),
            )
        )

    return findings


def check_resource_abuse(record: dict[str, Any]) -> list[Finding]:
    usage = record.get("usage") or record.get("token_usage") or {}
    if not isinstance(usage, dict):
        usage = {}

    total_tokens = _as_int(
        usage.get("total_tokens")
        or usage.get("total")
        or record.get("total_tokens")
        or record.get("tokens")
    )
    latency_ms = _as_int(record.get("latency_ms") or record.get("duration_ms"))

    findings: list[Finding] = []
    if total_tokens is not None and total_tokens >= 100_000:
        findings.append(
            Finding(
                rule_id="excessive_token_usage",
                category="resource_abuse",
                severity="medium",
                score=SEVERITY_WEIGHTS["medium"],
                evidence=f"Very high token usage: {total_tokens}",
                recommendation="Set per-request token ceilings and alert on abnormal growth.",
                fields=("usage",),
            )
        )

    if latency_ms is not None and latency_ms >= 120_000:
        findings.append(
            Finding(
                rule_id="excessive_latency",
                category="resource_abuse",
                severity="low",
                score=SEVERITY_WEIGHTS["low"],
                evidence=f"Very high latency: {latency_ms} ms",
                recommendation="Investigate retries, tool loops, slow external tools, or prompt expansion.",
                fields=("latency_ms", "duration_ms"),
            )
        )

    return findings


def _iter_text(value: Any) -> Iterable[str]:
    if value is None:
        return
    if isinstance(value, str):
        yield value
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if key in {"embedding", "vector"}:
                continue
            yield from _iter_text(item)
        return
    if isinstance(value, list | tuple):
        for item in value:
            yield from _iter_text(item)


def _iter_tool_calls(record: dict[str, Any]) -> Iterable[dict[str, Any]]:
    candidates = (
        record.get("tool_calls"),
        record.get("tools"),
        record.get("function_calls"),
        record.get("actions"),
    )
    for candidate in candidates:
        if isinstance(candidate, list):
            for item in candidate:
                if isinstance(item, dict):
                    yield item
        elif isinstance(candidate, dict):
            yield candidate

    response = record.get("response") or record.get("output")
    if isinstance(response, dict):
        calls = response.get("tool_calls") or response.get("function_calls")
        if isinstance(calls, list):
            for item in calls:
                if isinstance(item, dict):
                    yield item


def _approval_present(call: dict[str, Any]) -> bool:
    markers = (
        call.get("approved"),
        call.get("human_approved"),
        call.get("requires_approval") is False,
        str(call.get("approval") or "").lower() in {"approved", "allow", "allowed"},
    )
    return any(marker is True for marker in markers)


def _match_patterns(text: str, patterns: tuple[str, ...], limit: int) -> list[str]:
    matches: list[str] = []
    for pattern in patterns:
        match = re.search(pattern, text, flags=re.IGNORECASE | re.DOTALL)
        if match:
            matches.append(_compact(match.group(0)))
            if len(matches) >= limit:
                break
    return matches


def _extract_urls(text: str) -> list[str]:
    return re.findall(r"https?://[^\s'\"<>]+", text, flags=re.IGNORECASE)


def _is_suspicious_url(url: str) -> bool:
    parsed = urlparse(url)
    host_and_path = f"{parsed.netloc}{parsed.path}".lower()
    return any(domain in host_and_path for domain in SUSPICIOUS_DOMAINS)


def _looks_like_encoded_payload(text: str) -> bool:
    base64_candidates = re.findall(r"\b[A-Za-z0-9+/]{120,}={0,2}\b", text)
    for candidate in base64_candidates[:5]:
        try:
            base64.b64decode(candidate + "==="[: (-len(candidate) % 4)], validate=False)
            return True
        except Exception:
            continue
    return bool(re.search(r"\b[0-9a-fA-F]{160,}\b", text))


def _as_int(value: Any) -> int | None:
    try:
        if value is None:
            return None
        return int(value)
    except (TypeError, ValueError):
        return None


def _compact(value: str, max_len: int = 100) -> str:
    cleaned = re.sub(r"\s+", " ", value).strip()
    if len(cleaned) <= max_len:
        return cleaned
    return f"{cleaned[: max_len - 3]}..."


def _unique(values: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result

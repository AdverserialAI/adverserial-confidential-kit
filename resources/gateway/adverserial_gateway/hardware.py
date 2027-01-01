"""Subprocess bridge to the independently maintained hardware verifier."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
from typing import Any, Mapping, Optional

from adverserial import HardwareVerification

_MAX_OUTPUT = 64 * 1024
_VERIFIER_TIMEOUT_SECONDS = 35
_MAX_DETAIL_CHARS = 180
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]+")
_WHITESPACE = re.compile(r"\s+")
_REDACT_PATTERNS = (
    re.compile(r"Bearer\s+\S+", re.IGNORECASE),
    re.compile(r"\bsk-[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"https?://pccs\.phala\.network[^\s)]*", re.IGNORECASE),
)


def _sanitize_stderr(raw: bytes | None) -> str:
    """Extract one concise, safe diagnostic line from verifier stderr."""
    if not raw:
        return ""
    text = raw[:8192].decode("utf-8", errors="replace")
    chosen = ""
    for line in text.splitlines():
        candidate = line.strip()
        if not candidate:
            continue
        if candidate.startswith("adverserial-hardware-verify: warning:"):
            continue
        chosen = candidate
    if not chosen:
        return ""
    chosen = _CONTROL_CHARS.sub(" ", chosen)
    for pattern in _REDACT_PATTERNS:
        replacement = "TDX collateral endpoint" if "phala" in pattern.pattern else "[redacted]"
        chosen = pattern.sub(replacement, chosen)
    chosen = _WHITESPACE.sub(" ", chosen).strip()
    if len(chosen) > _MAX_DETAIL_CHARS:
        chosen = chosen[: _MAX_DETAIL_CHARS - 3].rstrip() + "..."
    return chosen


def verifier_from_command(command: str):
    """Return an SDK hardware-verifier callback.

    The command is executed without a shell. It receives a JSON object with
    evidence and expected bindings on stdin and must return a JSON object whose
    `verified` is true and whose `verifier` contains a name/version.
    """
    def verify(evidence: Mapping[str, Any], nonce: str, model: str, endpoint: Optional[str]) -> HardwareVerification:
        request = json.dumps({"evidence": evidence, "nonce": nonce, "model": model, "endpoint": endpoint}, separators=(",", ":")).encode()
        try:
            invocation = [command]
            if command.endswith(('.mjs', '.js')):
                node = Path(os.environ.get('ADVERSERIAL_NODE_EXECUTABLE', ''))
                if not node.is_absolute() or not node.is_file():
                    raise RuntimeError('ADVERSERIAL_NODE_EXECUTABLE must name an absolute Node executable')
                invocation = [str(node), command]
            completed = subprocess.run(
                invocation,
                input=request,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=_VERIFIER_TIMEOUT_SECONDS,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError("hardware verifier timed out fetching attestation collateral") from exc
        except OSError as exc:
            raise RuntimeError("hardware verifier could not run") from exc
        if len(completed.stdout) > _MAX_OUTPUT or completed.returncode != 0:
            detail = _sanitize_stderr(completed.stderr)
            raise RuntimeError(detail or "hardware verifier rejected the evidence")
        try:
            result = json.loads(completed.stdout)
        except ValueError as exc:
            raise RuntimeError("hardware verifier emitted invalid JSON") from exc
        if not isinstance(result, dict) or result.get("verified") is not True or not isinstance(result.get("verifier"), str) or not result["verifier"].strip():
            raise RuntimeError("hardware verifier rejected the evidence")
        return HardwareVerification(
            verified=True,
            verifier=result["verifier"].strip(),
            tee=result.get("tee") if isinstance(result.get("tee"), str) else None,
            gpu=result.get("gpu") if isinstance(result.get("gpu"), str) else None,
        )
    return verify

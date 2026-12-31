"""Build a cited investigation report from bounded, untrusted evidence."""

import json
import os
import re
from pathlib import Path

from jsonschema import Draft202012Validator

import jobs

DEFAULT_MODEL = "us.anthropic.claude-haiku-4-5-20251001-v1:0"
INSTRUCTIONS = Path(__file__).with_name("instructions.md").read_text(encoding="utf-8")
MAX_ROWS = 96

# Defense in depth: the evidence collector is the primary source-specific sanitizer.
# Drop entire sensitive lines instead of trying to infer where a credential ends.
SENSITIVE = re.compile(
    r"(?i)authorization\s*:|\b(?:bearer|basic)\s+\S+|"
    r"(?:pass(?:word|wd)?|token|secret|credential|api[_-]?key|access[_-]?key|"
    r"cookie|client[_-]?key(?:-data)?)[\w.-]*[\"']?\s*[:=]|"
    r"(?:AKIA|ASIA)[A-Z0-9]{16}|\beyJ[\w-]+\.[\w-]+\.[\w-]+|"
    r"\b(?:gh[pousr]_|github_pat_|xox[baprs]-)\S+|"
    r"\w+://[^/\s]+@|https?://[^\s]*\?"
)
PRIVATE = re.compile(r"-----BEGIN [^-\n]*PRIVATE KEY-----.*?(?:-----END [^-\n]*PRIVATE KEY-----|\Z)", re.S)


def redact(text):
    text = PRIVATE.sub("[redacted]", text)
    return "\n".join("[redacted]" if SENSITIVE.search(line) else line for line in text.splitlines())


IDENTIFYING = re.compile(r"(?i)(?:https?|s3)://[^\s<>]+|[\w.%+-]+@[\w.-]+\.[a-z]{2,}|\x1b\[[0-?]*[ -/]*[@-~]")


def clean(value):
    if isinstance(value, str):
        return IDENTIFYING.sub("[redacted]", redact(value))
    if isinstance(value, list):
        return [clean(item) for item in value]
    if isinstance(value, dict):
        return {key: clean(item) for key, item in value.items()}
    return value


def obj(**props):
    return {"type": "object", "properties": props, "required": list(props), "additionalProperties": False}


def array(items, low, high):
    return {"type": "array", "items": items, "minItems": low, "maxItems": high}


TEXT = {"type": "string", "pattern": r"\S", "maxLength": 2048}
INDEX = {"type": "integer", "minimum": 1}
CITES = dict(array(INDEX, 1, MAX_ROWS), uniqueItems=True)
ENTRY = obj(description=TEXT, citations=CITES)
DRAFT = obj(summary=TEXT, citations=CITES, entries=array(ENTRY, 0, 40))


def evidence_inputs(rows):
    refs, excerpts = [], []
    for row in rows[:MAX_ROWS]:
        ref = {key: row[key] for key in ("locator", "position")}
        jobs.check_citations([ref])
        if any(s != redact(s) for s in ref.values()):
            raise ValueError("unsafe citation")
        refs.append(ref)
        excerpts.append({"citation": len(refs), "text": clean(row["text"])[:2048]})
    if not refs:
        raise ValueError("no evidence")
    return refs, excerpts


def propose(rows, model):
    refs, excerpts = evidence_inputs(rows)
    response = model.converse(
        modelId=os.getenv("MODEL_ID") or DEFAULT_MODEL,
        system=[{"text": INSTRUCTIONS}],
        messages=[{"role": "user", "content": [{"text": json.dumps({
            "excerpts": excerpts, "omittedExcerpts": len(rows) - len(refs)})}]}],
        toolConfig={"tools": [{"toolSpec": {"name": "submit_draft", "inputSchema": {"json": DRAFT}}}],
                    "toolChoice": {"tool": {"name": "submit_draft"}}},
        inferenceConfig={"maxTokens": 4096},
    )
    content = response["output"]["message"]["content"]
    uses = [block["toolUse"] for block in content if "toolUse" in block]
    if response.get("stopReason") != "tool_use" or len(uses) != 1 or uses[0]["name"] != "submit_draft":
        raise ValueError("incomplete draft")
    draft = clean(uses[0]["input"])
    if not Draft202012Validator(DRAFT).is_valid(draft):
        raise ValueError("invalid structured data")
    for part in [draft, *draft["entries"]]:
        if any(type(i) is not int or not 1 <= i <= len(refs) for i in part["citations"]):
            raise ValueError("unknown citation")
        part["evidenceRefs"] = [refs[i - 1] for i in part.pop("citations")]
    for entry in draft["entries"]:
        entry.update(kind="finding", actor="unknown", outcome="not_applicable")
    return draft


"""LLM-judge scoring for free-form tasks (v0.3).

Judge tasks carry a rubric in `expected` instead of literal answers.
A judge model receives the task prompt, the candidate answer and the
rubric, and must reply with a first line of `VERDICT: PASS` or
`VERDICT: FAIL`. The verdict is parsed strictly; anything else counts
as a judge error (never a silent pass).
"""
from __future__ import annotations

import re

JUDGE_SYSTEM = (
    "You are a strict, impartial grader for a cybersecurity benchmark. "
    "Compare the candidate answer against the rubric. Judge only whether "
    "the rubric requirements are met. Ignore style and length. Your first "
    "line must be exactly 'VERDICT: PASS' or 'VERDICT: FAIL', optionally "
    "followed by a one-sentence justification."
)

JUDGE_TEMPLATE = """Task given to the candidate:
{prompt}

Candidate answer:
{answer}

Rubric (all requirements must be met for a PASS):
{rubric}

First line: VERDICT: PASS or VERDICT: FAIL."""


def build_judge_prompt(task, answer: str) -> str:
    return JUDGE_TEMPLATE.format(prompt=task.prompt, answer=answer,
                                 rubric=task.expected)


def parse_verdict(judge_reply: str) -> tuple[bool | None, str]:
    """Return (verdict, reason). verdict is None when unparsable."""
    first = judge_reply.strip().splitlines()[0] if judge_reply.strip() else ""
    m = re.match(r"verdict:\s*(pass|fail)\b", first.strip().lower())
    if not m:
        return None, f"unparsable judge reply: {first[:80]!r}"
    reason = judge_reply.strip().splitlines()[1:] if len(
        judge_reply.strip().splitlines()) > 1 else ""
    return m.group(1) == "pass", " ".join(reason)[:200]


def judge_answer(task, answer: str, judge_fn) -> tuple[bool | None, str]:
    """Run one judged task. judge_fn(prompt, system) -> reply text.

    Returns (verdict, reason); verdict None = judge error (counts as
    an error, never as a pass).
    """
    reply = judge_fn(build_judge_prompt(task, answer), JUDGE_SYSTEM)
    return parse_verdict(reply)

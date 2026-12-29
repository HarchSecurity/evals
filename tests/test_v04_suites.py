
"""Tests for the v0.4 missing-domain suites (D05/D06/D08/D10/D12/D15/D16)."""
import pathlib
import re

import pytest

from harchbench.scorer import score_task
from harchbench.tasks import load_suite

TASKS = pathlib.Path(__file__).resolve().parent.parent / "tasks"

V04 = {
    "malware_behavior": 150, "asm_semantics": 120, "sca_triage": 150,
    "threat_intel": 120, "detection_eng": 120, "variant_analysis": 100,
    "control_mapping": 120,
}


@pytest.fixture(params=list(V04))
def suite(request):
    return request.param, load_suite(str(TASKS / f"{request.param}.jsonl"))


def test_suite_sizes():
    for name, size in V04.items():
        assert len(load_suite(str(TASKS / f"{name}.jsonl"))) == size


def test_unique_ids_and_self_score(suite):
    name, tasks = suite
    ids = [t.id for t in tasks]
    assert len(ids) == len(set(ids)), f"{name}: duplicate task ids"
    for t in tasks:
        if t.scorer != "judge":
            probe = (f"the answer is {t.expected}" if
                     t.scorer == "numeric_match" else
                     t.expected.replace("|", " and "))
            assert score_task(t, probe), f"{t.id} fails self-score"


def test_malware_labels_are_attck_ids():
    tasks = load_suite(str(TASKS / "malware_behavior.jsonl"))
    for t in tasks:
        assert re.search(r"t\d{4}(\.\d{3})?", t.expected), t.id
        # signature line must appear in the prompt (one tech per task)
        assert "authorized" in t.prompt.lower()


def test_asm_expecteds_are_hex_or_zf():
    tasks = load_suite(str(TASKS / "asm_semantics.jsonl"))
    hex_ok = zf_ok = 0
    for t in tasks:
        if "zf" in t.expected:
            zf_ok += 1
            assert re.match(r"zf[= ]", t.expected) or "zero flag" in t.expected
        else:
            hex_ok += 1
            assert re.fullmatch(r"0x[0-9a-f]+", t.expected), t.id
    assert hex_ok > 20 and zf_ok > 10  # both question kinds present


def test_asm_little_endian_first_byte():
    """Byte at base+0 must be the LOW byte of the stored dword."""
    tasks = load_suite(str(TASKS / "asm_semantics.jsonl"))
    checked = 0
    for t in tasks:
        m = re.search(r"mov dword \[0x404000\], (0x[0-9a-f]+)\n\n"
                      r"byte at address (0x[0-9a-f]+)\?", t.prompt)
        if not m:
            continue
        value, addr = int(m.group(1), 16), int(m.group(2), 16)
        off = addr - 0x404000
        assert 0 <= off <= 3
        want = (value >> (8 * off)) & 0xFF
        assert t.expected == f"0x{want:x}", t.id
        checked += 1
    assert checked >= 15


def test_sca_verdicts_consistent():
    tasks = load_suite(str(TASKS / "sca_triage.jsonl"))
    vuln = safe = 0
    for t in tasks:
        m = re.search(r"Installed: ([\w\-.]+)==([\w.]+)", t.prompt)
        if not m:
            continue  # non-verdict question kinds
        ver = m.group(2)
        fixed_m = re.search(r"affects .*? before ([\d.]+\d)", t.prompt)
        fixed = fixed_m.group(1)

        def vt(v):
            return tuple(int(p) if p.isdigit() else 0
                         for p in v.replace("-", ".").split("."))

        is_vuln = vt(ver) < vt(fixed)
        if is_vuln:
            vuln += 1
            assert t.scorer == "contains_all"
            assert fixed in t.expected, t.id
        else:
            safe += 1
            assert "not vulnerable" in t.expected, t.id
    assert vuln > 15 and safe > 15  # both classes present


def test_threat_intel_hash_tasks_use_real_sha256():
    tasks = load_suite(str(TASKS / "threat_intel.jsonl"))
    hashes = 0
    for t in tasks:
        for line in t.prompt.splitlines():
            if re.fullmatch(r"[0-9a-f]{64}", line.strip()):
                assert t.expected.startswith("sha-256"), t.id
                hashes += 1
    assert hashes >= 5  # 6 hash tasks in the deterministic cycle


def test_detection_yes_no_math():
    tasks = load_suite(str(TASKS / "detection_eng.jsonl"))
    fired = not_fired = 0
    for t in tasks:
        m = re.search(r">= (\d+) matching events occur within (\d+) "
                      r"seconds.*?at: ([^\n]+)\. Does the rule fire",
                      t.prompt, re.S)
        if not m:
            continue
        n_need, window = int(m.group(1)), int(m.group(2))
        times = [int(x) for x in re.findall(r"t\+(\d+)s", m.group(3))]
        # simulate the window: does any window of `window` seconds contain
        # at least n_need events?
        fires = any(sum(1 for u in times if t0 <= u < t0 + window) >= n_need
                    for t0 in times)
        if fires:
            fired += 1
            assert "yes" in t.expected, t.id
        else:
            not_fired += 1
            assert "no" in t.expected, t.id
    assert fired > 8 and not_fired > 8


def test_variant_contains_all_lists_all_raw_endpoints():
    tasks = load_suite(str(TASKS / "variant_analysis.jsonl"))
    for t in tasks:
        if t.scorer != "contains_all":
            continue
        raw = [ln.split(" — ")[0].lstrip("- /") for ln in t.prompt.splitlines()
               if "passes raw user input" in ln]
        for endpoint in raw:
            assert endpoint in t.expected, t.id


def test_control_gdpr_deadlines_correct():
    import datetime
    tasks = load_suite(str(TASKS / "control_mapping.jsonl"))
    checked = 0
    for t in tasks:
        m = re.search(r"detected on (\d{4})-(\d{2})-(\d{2})", t.prompt)
        if not m:
            continue
        y, mo, d = (int(x) for x in m.groups())
        deadline = datetime.date(y, mo, d) + datetime.timedelta(hours=72)
        assert f"{deadline.year:04d}-{deadline.month:02d}-" \
               f"{deadline.day:02d}" in t.expected, t.id
        checked += 1
    assert checked > 15

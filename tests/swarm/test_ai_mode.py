"""AI mode vs demo mode, without a real model key.

A scripted stand-in for Gemini reads the real prompt the Drafter builds, picks a function from
the candidates listed in it, and answers in the real response schema. So everything in AI mode
runs for real except the model's judgement: the code-path trace, the prompt, schema parsing, the
choice of function, review, the regression test, the re-attack and the merge gate.
"""

import json
import re
import socket
from pathlib import Path
from types import SimpleNamespace

import pytest

from keewano.sqlite_store import SQLiteStore
from swarm.fixes import REFERENCE_FIXES
from swarm.heal import GeminiDrafter, NoFix, ReferenceDrafter, locate, review
from swarm.locate import CodeMap, changed_functions
from swarm.mission import MissionControl, mode_info, pick_drafter
from swarm.target import TARGETS_DIR, TargetRuntime, load_pushes, load_target

target = load_target("vampi")
UPSTREAM = TARGETS_DIR / "vampi" / "upstream"
installed = pytest.mark.skipif(not TargetRuntime(target).is_installed(),
                               reason="VAmPI not set up (uv run python -m swarm setup vampi)")
BLOCK = re.compile(r"\[(\d+)\] (\S+):(\S+)\(\)  \(path: [^\n]*\)\n```python\n(.*?)```", re.S)


class ScriptedModel:
    """Answers like a model would. `wrong=True` picks a function that isn't the culprit and
    makes a harmless edit, to prove the verification gate catches a bad AI choice."""

    def __init__(self, wrong: bool = False, answer: str | None = None):
        self.wrong, self.answer, self.prompts = wrong, answer, []
        self.models = SimpleNamespace(generate_content=self.generate_content)

    def generate_content(self, model, contents, config):
        self.prompts.append(contents)
        if self.answer is not None:
            return SimpleNamespace(text=self.answer, usage_metadata=None)
        title = re.search(r"^Finding: (.+)$", contents, re.M).group(1)
        s = next(x for x in target.scenarios if x.title == title)
        blocks = [(int(i), f, q, src) for i, f, q, src in BLOCK.findall(contents)]
        right = [b for b in blocks if (b[1], b[2].split(".")[-1]) == (s.fix.file, s.fix.function)]
        if self.wrong:
            i, _, _, src = next(b for b in blocks if b not in right)
            new = src.rstrip("\n") + "  # looks fine\n"
        else:
            i, _, _, src = right[0]
            new = REFERENCE_FIXES["vampi"][s.id]
        out = {"candidate": i, "why_here": "the proof's response is built here",
               "edits": [{"old": src, "new": new}], "rationale": "scripted"}
        return SimpleNamespace(text=json.dumps(out), usage_metadata=None)


def _finding(s):
    from contracts.labels import Verdict
    from swarm.attack import Finding
    from swarm.checks import CheckResult
    return Finding(s, s.agent, CheckResult(Verdict.CONFIRMED, "proven", ["a", "b"], 0,
                                           [{"method": "GET", "path": "/x", "status": 200,
                                             "note": "n"}]), 1.0)


# --- locating code from the source, not from the hint ----------------------------------------


@installed
def test_every_fix_location_is_on_the_traced_code_path():
    cm = CodeMap(UPSTREAM, UPSTREAM / target.openapi_path)
    for s in target.scenarios:
        path = cm.path_for(s.endpoint)
        assert path and path[0].via == [path[0].qualname]  # the handler comes first
        assert (s.fix.file, s.fix.function) in [c.key for c in path], s.id


@installed
def test_push_diffs_map_to_the_functions_they_change(tmp_path):
    from swarm.heal import replace_function
    for push in load_pushes("vampi"):
        before = (UPSTREAM / push.file).read_text()
        after = replace_function(before, push.function, push.code)
        a, b = tmp_path / "a.py", tmp_path / "b.py"
        a.write_text(before)
        b.write_text(after)
        import subprocess
        diff = subprocess.run(["git", "diff", "--no-index", "-U0", str(a), str(b)],
                              capture_output=True, text=True).stdout
        diff = diff.replace(f"b{b}", f"b/{push.file}").replace(str(b), push.file)
        touched = changed_functions(diff, lambda rel, src=after: src)
        assert touched == [(push.file, push.function)], push.id


# --- the drafters ----------------------------------------------------------------------------


@installed
def test_ai_drafter_picks_the_function_and_writes_a_reviewable_fix():
    cm = CodeMap(UPSTREAM, UPSTREAM / target.openapi_path)
    model = ScriptedModel()
    drafter = GeminiDrafter(client=model, model="scripted")
    for s in target.scenarios:
        cands = cm.path_for(s.endpoint)
        d = drafter.draft(_finding(s), cands)
        assert (d.file, d.function) == (s.fix.file, s.fix.function)
        assert d.located.startswith("scripted chose")
        source = (UPSTREAM / d.file).read_text()
        review(source, d, locate(source, d.function), d.file)
    # The prompt carries the proof and every candidate's code, and no answer key.
    p = model.prompts[0]
    assert "Attack chain:" in p and "```python" in p and "fix:" not in p
    assert drafter.calls == len(target.scenarios)


@installed
@pytest.mark.parametrize("answer,match", [
    ('{"candidate": 99, "why_here": "x", "edits": [], "rationale": "x"}', "isn't on the path"),
    ("not json", "no usable answer"),
])
def test_ai_drafter_refuses_bad_model_answers(answer, match):
    cm = CodeMap(UPSTREAM, UPSTREAM / target.openapi_path)
    s = target.scenarios[0]
    drafter = GeminiDrafter(client=ScriptedModel(answer=answer), model="scripted")
    with pytest.raises(NoFix, match=match):
        drafter.draft(_finding(s), cm.path_for(s.endpoint))


def test_demo_drafter_needs_its_function_on_the_traced_path():
    s = target.scenarios[0]
    with pytest.raises(NoFix, match="not on the traced path"):
        ReferenceDrafter("vampi").draft(_finding(s), [])


def test_mode_is_demo_without_a_key_or_when_offline(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setattr("attack.agent.gemini.load_dotenv", lambda *a, **k: None)
    d, why = pick_drafter(target, offline=False)
    assert d.mode == "demo" and "no GEMINI_API_KEY" in why
    monkeypatch.setenv("GEMINI_API_KEY", "x")
    d, why = pick_drafter(target, offline=True)
    assert d.mode == "demo" and "offline" in why
    ai = mode_info(GeminiDrafter(client=ScriptedModel(), model="m"), "key set")
    assert ai["name"] == "ai" and "AI mode" in ai["summary"]


# --- end to end against the real app ---------------------------------------------------------


def _port_free(port: int) -> bool:
    with socket.socket() as sock:
        return sock.connect_ex(("127.0.0.1", port)) != 0


port_free = pytest.mark.skipif(not _port_free(target.port), reason="port in use")


def _control(tmp_path: Path, model: ScriptedModel) -> MissionControl:
    return MissionControl(
        store=SQLiteStore(tmp_path / "e.sqlite3"), data_dir=tmp_path,
        drafter_factory=lambda t, offline: (GeminiDrafter(client=model, model="scripted"),
                                            "scripted model"))


@installed
@port_free
def test_ai_mode_mission_fixes_everything_the_model_located(tmp_path):
    control = _control(tmp_path, ScriptedModel())
    try:
        control.set_autopilot("vampi", True)
        m = control.run_sync("vampi")
        assert m.mode["name"] == "ai" and m.phase == "done", m.error
        for sid, fx in m.healers.fixes.items():
            assert fx.stage == "committed", (sid, fx.reason)
            assert fx.author == "Gemini (scripted)" and "scripted chose" in fx.located
        assert m.pr["merged_by"] == "Autopilot"
        assert m.snapshot()["ai_usage"]["calls"] == 6
    finally:
        control.shutdown()


@installed
@port_free
def test_a_wrong_ai_choice_is_caught_and_never_merged(tmp_path):
    control = _control(tmp_path, ScriptedModel(wrong=True))
    try:
        control.set_autopilot("vampi", True)
        rt = control.runtime("vampi")
        before = rt.head(rt.MAIN)
        m = control.run_sync("vampi")
        fixes = m.healers.fixes.values()
        assert all(fx.stage == "rejected" for fx in fixes)
        assert all("re-attack" in fx.reason or "test" in fx.reason for fx in fixes)
        assert m.pr is None and rt.head(rt.MAIN) == before  # autopilot merged nothing
    finally:
        control.shutdown()

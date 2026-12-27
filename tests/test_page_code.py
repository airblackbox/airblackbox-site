"""Code shown on the site has to work with the released package.

    pip install "air-blackbox[langchain]" air-trust air-compliance langchain numpy pytest cryptography
    python -m pytest tests/test_page_code.py

Three checks:
1. Every `air_blackbox` (or `air_trust`) import and every `air-blackbox` command on every page exists.
2. Every `air-trust` and `air-compliance` command matches that package's own --help.
3. Every block marked <pre data-run="name"> is executed, with a stand-in model.
"""
import sys
import subprocess
import os
import html
import importlib
import pathlib
import re
import shlex

import pytest

pytest.importorskip("air_blackbox")
from air_blackbox.cli import main as cli  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
PAGES = [p for p in sorted(ROOT.rglob("*.html")) if "node_modules" not in p.parts and p.name != "index_backup.html"]


def text(fragment):
    return html.unescape(re.sub(r"<[^>]+>", "", fragment))


def code_of(page):
    return "\n".join(text(b) for b in re.findall(r"<(?:pre|code)[^>]*>([\s\S]*?)</(?:pre|code)>", page.read_text()))


@pytest.mark.parametrize("page", PAGES, ids=lambda p: str(p.relative_to(ROOT)))
def test_imports_exist(page):
    missing = []
    for module, names in re.findall(r"^\s*(?:\+ )?from ((?:air_blackbox|air_trust|air_compliance|air_langchain_trust)[\w.]*) import (\([^)]*\)|[^\n#]+)", code_of(page), re.M):
        for name in re.findall(r"\w+", re.sub(r"\bas \w+", "", names)):
            try:
                getattr(importlib.import_module(module), name)
            except (ImportError, AttributeError):
                missing.append(f"{module}.{name}")
    for module in re.findall(r"python3? -m (air_blackbox[\w.]*)", code_of(page)):
        try:
            importlib.import_module(module)
        except ImportError:
            missing.append(f"python -m {module}")
    assert not missing


@pytest.mark.parametrize("page", PAGES, ids=lambda p: str(p.relative_to(ROOT)))
def test_commands_exist(page):
    wrong = []
    for line in re.findall(r"(?:^|[\s$`'\"&])air-blackbox (?!v?\d)([a-z][^\n<&|#]*)", code_of(page).replace("\\\n", " ")):
        try:
            words = shlex.split(line)
        except ValueError:
            words = line.split()
        command = cli.commands.get(words[0])
        if command is None:
            wrong.append(f"no command: {line.strip()}")
            continue
        for i, word in enumerate(words):
            if not word.startswith("--"):
                continue
            name, _, value = word.partition("=")
            option = next((o for o in command.params if name in o.opts), None)
            if option is None and not hasattr(command, "commands") and name != "--help":
                wrong.append(f"no option {name}: {line.strip()}")
            elif option is not None and hasattr(option.type, "choices"):
                value = value or (words[i + 1] if i + 1 < len(words) else "")
                if value not in option.type.choices:
                    wrong.append(f"{name} {value}: {line.strip()}")
    assert not wrong


@pytest.mark.parametrize("page", PAGES, ids=lambda p: str(p.relative_to(ROOT)))
def test_companion_commands_exist(page, tmp_path):
    """`air-trust` and `air-compliance`, checked against each package's own --help."""
    text = code_of(page).replace("\\\n", " ")
    wrong = []
    for name, rest in re.findall(r"(?:python3? -m |^|[\s$`])(air[-_](?:trust|compliance)) ([^\n<>&|#`]+)", text, re.M):
        module = name.replace("-", "_")
        words = rest.split()
        if words[0] == "import" or not re.match(r"[a-z.-]+$|/", words[0]):
            continue
        pytest.importorskip(module)
        if module == "air_compliance" and words[0] in ("scan", "check"):
            wrong.append(f"no command: {name} {rest}")
            continue
        sub = [words[0]] if module == "air_trust" else []
        shown = subprocess.run([sys.executable, "-m", module, *sub, "--help"],
                               capture_output=True, text=True, cwd=tmp_path)
        if shown.returncode:
            wrong.append(f"no command: {name} {rest}")
            continue
        known = set(re.findall(r"--[a-z-]+", shown.stdout))
        wrong += [f"no option {w}: {name} {rest}" for w in words if w.startswith("--") and w.split("=")[0] not in known]
    assert not wrong


def stand_in(*calls):
    """A chat model that asks for these tool calls, then finishes."""
    from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
    from langchain_core.messages import AIMessage

    class Model(GenericFakeChatModel):
        def bind_tools(self, *args, **kwargs):
            return self

    turns = [AIMessage(content="", tool_calls=[{"name": n, "args": a, "id": str(i)}]) for i, (n, a) in enumerate(calls)]
    return Model(messages=iter(turns + [AIMessage(content="Done.")]))


def blocks(page):
    return {name: text(body) for name, body in re.findall(r'<pre data-run="([\w-]+)">\s*<code>([\s\S]*?)</code>', (ROOT / page).read_text())}


@pytest.fixture
def workdir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("TRUST_SIGNING_KEY", "test-secret")
    return tmp_path


def run(source, **names):
    source = source.replace('"openai:gpt-4o-mini"', "MODEL")
    exec(compile(source, "page", "exec"), names)
    return names


def verified(workdir):
    from air_blackbox.replay.engine import ReplayEngine
    engine = ReplayEngine(runs_dir=str(workdir / "runs"))
    return engine.load(), engine.verify_chain().intact


LANGCHAIN = "blog/langchain-eu-ai-act-compliance.html"


def test_langchain_recording(workdir):
    pytest.importorskip("langchain.agents")
    out = run(blocks(LANGCHAIN)["record"], MODEL=stand_in(("web_search", {"query": "weather"})))
    assert out["air"].event_count == 3
    assert verified(workdir) == (3, True)


@pytest.mark.parametrize("answer,deleted", [("yes", True), ("no", False)])
def test_langchain_full_example(workdir, monkeypatch, answer, deleted):
    pytest.importorskip("langchain.agents")
    asked = []
    monkeypatch.setattr("builtins.input", lambda prompt="": asked.append(prompt) or answer)
    out = run(blocks(LANGCHAIN)["full"], MODEL=stand_in(("delete_record", {"record_id": "123"})))
    assert len(asked) == 1 and "123" in asked[0]
    messages = " ".join(str(m.content) for m in out["result"]["messages"])
    assert ("Record 123 deleted" in messages) is deleted
    assert verified(workdir)[1]


def test_langchain_blocks_injection(workdir, capsys):
    run(blocks(LANGCHAIN)["injection"])
    assert "Blocked" in capsys.readouterr().out


def test_articles_9_15(workdir, capsys):
    import numpy as np
    page = blocks("blog/eu-ai-act-articles-9-15-technical-requirements.html")
    (workdir / "agent.py").write_text("import openai\nopenai.OpenAI().chat.completions.create(model='x', messages=[])\n")
    run(page["risk-scan"])
    assert "FAIL LLM call error handling" in capsys.readouterr().out

    class Model:
        def predict(self, x):
            return (x[:, 0] > 0).astype(int)
    x = np.random.default_rng(0).normal(size=(200, 3))
    run(page["robustness"], model=Model(), X_test=x, y_test=(x[:, 0] > 0).astype(int))
    assert "Injection caught: True" in capsys.readouterr().out


@pytest.mark.parametrize("page", ["blog/eu-ai-act-august-2026-deadline.html", "blog/eu-ai-act-compliance-checklist.html"])
def test_recorder_examples(workdir, monkeypatch, page):
    import sys
    import types
    from air_blackbox import recorder
    monkeypatch.setattr(recorder.Recorder, "_anchor", lambda self, records: {"anchored": False, "reason": "test"})
    fake = types.ModuleType("your_model")
    fake.YourAIModel = type("YourAIModel", (), {"predict": lambda self, data: "approve"})
    monkeypatch.setitem(sys.modules, "your_model", fake)
    out = run(blocks(page)["record"], user_data={"income": 1})
    assert pathlib.Path(out["rec"].bundle_path).exists()


@pytest.mark.parametrize("name", ["c1", "c2", "c4", "c5", "c6"])
def test_six_checks(workdir, monkeypatch, capsys, name):
    if name in ("c2", "c4"):
        pytest.importorskip("langchain.agents")
    monkeypatch.setattr("builtins.input", lambda prompt="": "yes")
    run(blocks("blog/6-technical-checks.html")[name], MODEL=stand_in())
    expected = {"c1": "permit\nrequire_approval\nforbid", "c5": "Approved", "c6": "True"}.get(name, "")
    assert expected in capsys.readouterr().out


def test_signed_handoff(workdir, monkeypatch, capsys):
    pytest.importorskip("air_trust")
    monkeypatch.setenv("HOME", str(workdir))
    run(blocks("blog/proving-the-handoff.html")["handoff"])
    assert capsys.readouterr().out.strip().endswith("1")


def test_article_11_scripts(workdir, monkeypatch):
    monkeypatch.setenv("PATH", os.path.dirname(sys.executable) + os.pathsep + os.environ["PATH"])
    monkeypatch.setenv("AIR_BLACKBOX_TELEMETRY", "off")
    page = blocks("blog/article-11-technical-documentation-ai-systems.html")
    (workdir / "agent.py").write_text("import openai\n")
    run(page["scan-doc"])
    assert "Risk Management" in (workdir / "docs/code-scan.md").read_text()
    with pytest.raises(SystemExit, match="Missing"):
        run(page["tech-file"])
    for name in ("model_card", "risk_register", "data_sheet", "oversight", "test_results"):
        (workdir / "docs" / f"{name}.md").write_text(name)
    run(page["tech-file"])
    assert "risk_register" in (workdir / "docs/technical_file.md").read_text()

"""CLI tests (need typer + rich installed: ``uv sync``)."""

import pytest

typer = pytest.importorskip("typer")
pytest.importorskip("rich")

from typer.testing import CliRunner  # noqa: E402

from saperlipopette.cli import app  # noqa: E402


@pytest.fixture
def run(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("COLUMNS", "250")
    runner = CliRunner()

    def _run(*args, input=None):
        return runner.invoke(app, list(args), input=input, catch_exceptions=False)

    return _run


def test_full_flow(run, fixtures):
    assert run("workspace", "create", "client").exit_code == 0
    r = run("-w", "client", "import", "usr02", str(fixtures["se16"]), "--sid", "SYN", "--yes")
    assert r.exit_code == 0, r.output
    assert "import #1 written" in r.output
    r = run("-w", "client", "users", "--status", "password_disabled")
    assert r.exit_code == 0
    assert "SSO_ONLY" in r.output
    r = run("-w", "client", "stats")
    assert r.exit_code == 0 and "Password logon disabled" in r.output
    r = run("-w", "client", "import", "usr02", str(fixtures["se17"]), "--sid", "SYN", "--yes")
    assert "identical snapshot already imported" in r.output
    r = run("-w", "client", "workspace", "info")
    assert r.exit_code == 0 and "SYN" in r.output


def test_dry_run_and_mandant_required(run, fixtures):
    run("workspace", "create", "client")
    r = run("import", "usr02", str(fixtures["se16n"]), "--sid", "SYN")
    assert r.exit_code == 1 and "--mandant is required" in r.output
    r = run("import", "usr02", str(fixtures["se16n"]), "--sid", "SYN", "-m", "100", "--dry-run")
    assert r.exit_code == 0 and "dry run" in r.output
    r = run("users")
    assert "0 account(s) shown" in r.output


def test_confirmation_prompt(run, fixtures):
    run("workspace", "create", "client")
    r = run("import", "usr02", str(fixtures["se16n"]), "--sid", "SYN", "-m", "100", input="n\n")
    assert "cancelled" in r.output or "--yes" in r.output


def test_unknown_status(run):
    run("workspace", "create", "client")
    r = run("users", "--status", "pwned")
    assert r.exit_code == 1


def test_import_auto_overrides(run, fixtures):
    run("workspace", "create", "client")
    r = run("import", "auto", str(fixtures["se16n"]), "--sid", "SYN", "-m", "100")
    assert r.exit_code == 0, r.output
    assert "usr02" in r.output and "account(s)" in r.output


def test_import_auto_missing_sid_noninteractive(run, fixtures):
    run("workspace", "create", "client")
    # No --sid and no TTY: must not hang; reports an error row instead of prompting.
    r = run("import", "auto", str(fixtures["se16"]))
    assert r.exit_code == 0, r.output
    assert "no SID" in r.output


def test_workspace_delete(run, tmp_path):
    run("workspace", "create", "todelete")
    out = tmp_path / "workspaces" / "todelete"
    out.mkdir(parents=True, exist_ok=True)
    (out / "x.txt").write_text("x")
    r = run("-w", "todelete", "workspace", "delete", "--yes")
    assert r.exit_code == 0, r.output
    assert not (tmp_path / "workspaces" / "todelete.db").exists()
    assert not out.exists()


def test_workspace_use(run):
    run("workspace", "create", "w1", "--no-use")
    run("workspace", "create", "w2", "--no-use")
    assert run("workspace", "info").exit_code == 1  # ambiguous: no selection, nothing active
    assert run("workspace", "use", "w1").exit_code == 0
    r = run("workspace", "info")
    assert r.exit_code == 0 and "w1" in r.output
    r = run("workspace", "list")
    assert "*" in r.output and "w1" in r.output


def test_findings_command(run, fixtures):
    run("workspace", "create", "client")
    run("-w", "client", "import", "usr02", str(fixtures["se16"]), "--sid", "SYN", "--yes")
    r = run("-w", "client", "findings")
    assert r.exit_code == 0, r.output
    r = run("-w", "client", "findings", "--format", "json")
    assert r.exit_code == 0
    import json as _json

    data = _json.loads(r.output)
    assert isinstance(data, list)
    assert all({"key", "severity", "title", "count"} <= set(f) for f in data)
    r = run("-w", "client", "findings", "-f", "csv")
    assert r.exit_code == 0 and "severity,key,count" in r.output
    r = run("-w", "client", "findings", "-f", "bogus")
    assert r.exit_code == 1


def test_users_exploitability_summary(run, fixtures):
    run("workspace", "create", "client")
    run("-w", "client", "import", "usr02", str(fixtures["se16"]), "--sid", "SYN", "--yes")
    r = run("-w", "client", "users")
    assert r.exit_code == 0 and "exploitable:" in r.output


def test_workspace_create_activates(run):
    run("workspace", "create", "client")
    r = run("workspace", "use")  # no name -> show the active one
    assert r.exit_code == 0 and "client" in r.output
    r = run("workspace", "create", "second", "--no-use")
    assert r.exit_code == 0
    r = run("workspace", "use")
    assert "client" in r.output and "second" not in r.output

"""Regression tests for all 6 reported code-health-bot issues."""

import json
import os
import shutil
import tempfile

import pytest

import analyzers.test_analyzer as test_analyzer_mod
from analyzers.dependency_analyzer import _is_version_vulnerable
from config import AnalysisConfig, DEFAULT_EXTENSIONS
from engine import run_analysis
from reports.sarif_report import SARIFReport


# ── Issue 1: Security scan must NOT skip config.py, client.py, or tests/ ──

@pytest.mark.parametrize("rel_path", [
    "settings.py",
    "config.py",
    "client.py",
    "prompts.py",
    "test_all.py",
    "tests/test_auth.py",
    "tests/test_client.py",
])
def test_security_scans_config_client_and_tests_directories(rel_path):
    tmp = tempfile.mkdtemp(prefix="chb-sec-")
    try:
        full_path = os.path.join(tmp, rel_path.replace("/", os.sep))
        os.makedirs(os.path.dirname(full_path), exist_ok=True)
        with open(full_path, "w", encoding="utf-8") as f:
            f.write('db_password = "SuperSecret123!"\nresult = eval(user_input)\n')

        cfg = AnalysisConfig(target_directory=tmp, active_analyzers=["security"])
        results = run_analysis(tmp, cfg)
        sec_issues = results["Security"]["issues"]
        rule_ids = {i["rule"] for i in sec_issues}
        assert "SEC001" in rule_ids, f"Secret missed in {rel_path}: {sec_issues}"
        assert "SEC002" in rule_ids, f"eval() missed in {rel_path}: {sec_issues}"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ── Issue 2: CVE check runs by default and compares versions accurately ──

def test_dependency_cve_default_run_and_version_comparison():
    tmp = tempfile.mkdtemp(prefix="chb-dep-")
    try:
        with open(os.path.join(tmp, "requirements.txt"), "w", encoding="utf-8") as f:
            f.write("flask==1.0\n")

        # Default AnalysisConfig — .txt/.json NOT manually added to extensions
        cfg = AnalysisConfig(target_directory=tmp)
        results = run_analysis(tmp, cfg)
        dep_issues = results["Dependencies"]["issues"]
        cve_issues = [i for i in dep_issues if i["rule"] == "DEP002"]
        assert len(cve_issues) == 1, f"Expected flask==1.0 CVE in default scan, got: {dep_issues}"
        assert "flask" in cve_issues[0]["message"].lower()
        assert cve_issues[0]["severity"] == "critical"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_dependency_fixed_version_not_flagged_as_vulnerable():
    tmp = tempfile.mkdtemp(prefix="chb-dep-safe-")
    try:
        with open(os.path.join(tmp, "requirements.txt"), "w", encoding="utf-8") as f:
            f.write("flask==3.1.0\nrequests==2.32.3\nurllib3==2.2.2\n")
        with open(os.path.join(tmp, "package.json"), "w", encoding="utf-8") as f:
            json.dump({"dependencies": {"lodash": "4.17.21", "axios": "1.7.2"}}, f)

        cfg = AnalysisConfig(target_directory=tmp)
        results = run_analysis(tmp, cfg)
        dep_issues = results["Dependencies"]["issues"]
        cve_issues = [i for i in dep_issues if i["rule"] == "DEP002"]
        assert cve_issues == [], f"Modern safe versions falsely flagged: {cve_issues}"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_dependency_version_comparison_edge_cases():
    assert _is_version_vulnerable("==1.0", "3.0.0") is True
    assert _is_version_vulnerable("==3.0.0", "3.0.0") is False
    assert _is_version_vulnerable("==3.1.0", "3.0.0") is False
    assert _is_version_vulnerable(">=3.0.0", "3.0.0") is False
    assert _is_version_vulnerable(">=1.0,<2.0", "3.0.0") is True
    assert _is_version_vulnerable("^4.17.21", "4.17.21") is False
    assert _is_version_vulnerable("4.17.20", "4.17.21") is True


# ── Issue 3: API authentication, CORS, Origin guard, and path sandboxing ──

def test_api_security_guards_and_live_http():
    """API kimlik doğrulama, CORS, Origin/Referer ve yol sandbox korumalarını test et."""
    try:
        import fastapi  # noqa: F401
        import uvicorn
    except ImportError:
        try:
            import pytest
            pytest.skip("fastapi/uvicorn not installed in minimal test environment")
        except ImportError:
            return

    import socket
    import threading
    import time
    import urllib.error
    import urllib.request
    from unittest.mock import patch
    import api.server as srv

    allowed_dir = tempfile.mkdtemp(prefix="chb-api-allowed-")
    outside_dir = tempfile.mkdtemp(prefix="chb-api-outside-")
    reports_dir = os.path.join(allowed_dir, "_reports")
    try:
        with open(os.path.join(allowed_dir, "app.py"), "w", encoding="utf-8") as f:
            f.write("def ok():\n    return 1\n")

        env_overrides = {
            "API_KEY": "unit-test-secret-key-123",
            "API_ALLOWED_SCAN_ROOTS": allowed_dir,
            "API_REPORTS_DIR": reports_dir,
        }
        with patch.dict(os.environ, env_overrides, clear=False):
            for k in ("API_ALLOW_UNAUTHENTICATED", "API_ALLOWED_ORIGINS", "API_ALLOW_AUTO_LLM"):
                os.environ.pop(k, None)

            # Pick free localhost port
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            sock.close()

            config = uvicorn.Config(srv.app, host="127.0.0.1", port=port, log_level="error")
            server = uvicorn.Server(config)
            thread = threading.Thread(target=server.run, daemon=True)
            thread.start()
            for _ in range(50):
                if server.started:
                    break
                time.sleep(0.05)

            base = f"http://127.0.0.1:{port}"

            def _req(method, path, body=None, headers=None):
                hdrs = dict(headers or {})
                data = None
                if body is not None:
                    data = json.dumps(body).encode("utf-8")
                    hdrs.setdefault("Content-Type", "application/json")
                req = urllib.request.Request(base + path, data=data, headers=hdrs, method=method)
                try:
                    with urllib.request.urlopen(req, timeout=10) as resp:
                        return resp.status, dict(resp.headers), resp.read().decode("utf-8")
                except urllib.error.HTTPError as e:
                    return e.code, dict(e.headers), e.read().decode("utf-8")

            try:
                # 1. /health works without auth
                st, _, _ = _req("GET", "/health")
                assert st == 200

                # 2. /config and /scan reject unauthenticated requests (401)
                st, _, _ = _req("GET", "/config")
                assert st == 401
                st, _, _ = _req("POST", "/scan", {"target": allowed_dir})
                assert st == 401

                auth_hdr = {"X-API-Key": "unit-test-secret-key-123"}

                # 3. Foreign Origin is blocked (403) & no wildcard CORS header
                st, hdrs, _ = _req("POST", "/scan", {"target": allowed_dir}, {**auth_hdr, "Origin": "https://evil.example"})
                assert st == 403
                assert "Access-Control-Allow-Origin" not in hdrs

                # 4. Foreign Referer is blocked (403)
                st, _, _ = _req("POST", "/scan", {"target": allowed_dir}, {**auth_hdr, "Referer": "https://evil.example/pwn"})
                assert st == 403

                # 5. Non-JSON Content-Type is rejected (415)
                st, _, _ = _req("POST", "/scan", None, {**auth_hdr, "Content-Type": "text/plain"})
                assert st == 415

                # 6. Arbitrary scan target outside allowed roots is blocked (403)
                st, _, _ = _req("POST", "/scan", {"target": outside_dir, "formats": ["json"]}, auth_hdr)
                assert st == 403

                # 7. Arbitrary report output_directory is blocked (403)
                outside_reports = os.path.join(outside_dir, "pwn-reports")
                st, _, _ = _req("POST", "/scan", {"target": allowed_dir, "formats": ["json"], "output_directory": outside_reports}, auth_hdr)
                assert st == 403
                assert not os.path.exists(outside_reports)

                # 8. Path traversal in output_directory is blocked (403)
                st, _, _ = _req("POST", "/scan", {"target": allowed_dir, "formats": ["json"], "output_directory": "../../outside"}, auth_hdr)
                assert st == 403

                # 9. Authorized valid scan inside sandbox succeeds (200) via Bearer token
                st, _, body_text = _req(
                    "POST", "/scan",
                    {"target": allowed_dir, "analyzers": ["quality"], "formats": ["json"]},
                    {"Authorization": "Bearer unit-test-secret-key-123"},
                )
                assert st == 200, body_text
                body = json.loads(body_text)
                assert body["status"] == "completed"
                assert len(body["reports"]) == 1
                assert os.path.realpath(body["reports"][0]).startswith(os.path.realpath(reports_dir))
            finally:
                server.should_exit = True
                thread.join(timeout=3)
    finally:
        shutil.rmtree(allowed_dir, ignore_errors=True)
        shutil.rmtree(outside_dir, ignore_errors=True)


def test_api_refuses_non_loopback_bind_without_api_key():
    try:
        import fastapi  # noqa: F401
    except ImportError:
        try:
            import pytest
            pytest.skip("fastapi not installed in minimal test environment")
        except ImportError:
            return
    from unittest.mock import patch
    import api.server as srv
    env_clean = {k: v for k, v in os.environ.items() if k not in ("API_KEY", "CODE_HEALTH_API_KEY")}
    with patch.dict(os.environ, env_clean, clear=True):
        old = srv._EPHEMERAL_API_KEY
        srv._EPHEMERAL_API_KEY = None
        try:
            try:
                srv.validate_bind_security("0.0.0.0")
                raise AssertionError("Should refuse 0.0.0.0 without API_KEY")
            except SystemExit:
                pass
        finally:
            srv._EPHEMERAL_API_KEY = old


# ── Issue 5: SARIF never emits line 0 or column 0 and avoids synthetic URIs ──

def test_sarif_project_level_and_zero_line_compliance():
    tmp = tempfile.mkdtemp(prefix="chb-sarif-")
    try:
        out_path = os.path.join(tmp, "out.sarif")
        results = {
            "Test Coverage": {
                "score": 50,
                "summary": {"high": 1},
                "issues": [{
                    "severity": "high",
                    "file": "(proje geneli)",
                    "line": 0,
                    "column": 0,
                    "message": "Low coverage",
                    "suggestion": "Add tests",
                    "rule": "TEST001",
                }],
            },
            "Quality": {
                "score": 90,
                "summary": {"low": 1},
                "issues": [{
                    "severity": "low",
                    "file": "src/app.py",
                    "line": 5,
                    "column": 0,
                    "message": "Issue",
                    "suggestion": "",
                    "rule": "Q006",
                }],
            },
        }
        SARIFReport("demo").generate(results, out_path)
        with open(out_path, encoding="utf-8") as f:
            sarif = json.load(f)

        assert sarif["runs"][0]["tool"]["driver"]["informationUri"] == "https://github.com/xqmo910-code/code-health-bot"
        for res in sarif["runs"][0]["results"]:
            phys = res["locations"][0]["physicalLocation"]
            region = phys["region"]
            uri = phys["artifactLocation"]["uri"]
            assert region["startLine"] >= 1, f"SARIF startLine < 1: {region}"
            assert region["startColumn"] >= 1, f"SARIF startColumn < 1: {region}"
            assert not uri.startswith("("), f"Synthetic URI leaked into SARIF: {uri}"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_test_analyzer_emits_valid_file_and_line():
    ta = test_analyzer_mod.TestAnalyzer()
    res = ta.analyze_project(["src/main.py", "src/util.py"], [], AnalysisConfig())
    assert len(res.issues) == 1
    assert res.issues[0].line_number >= 1
    assert not res.issues[0].file_path.startswith("(")


# ── Issue 6: 20+ programming languages scanned by default ──

def test_default_config_scans_20_plus_languages():
    cfg = AnalysisConfig()
    assert len(cfg.extensions) >= 25
    for ext in (".py", ".js", ".ts", ".java", ".go", ".rs", ".rb", ".php", ".cs", ".cpp", ".c", ".swift", ".kt", ".sh", ".sql"):
        assert ext in cfg.extensions

    tmp = tempfile.mkdtemp(prefix="chb-langs-")
    try:
        samples = {
            "app.go": 'package main\nfunc run() {\n    password := "GoSecretPass99"\n}\n',
            "Main.java": 'public class Main {\n    String api_key = "JavaApiKey99999";\n}\n',
            "app.php": '<?php\nfunction run($x) {\n    eval($x);\n    $password = "PhpSecret12345";\n}\n',
            "lib.rs": 'fn main() {\n    let secret = "RustSecret1234";\n}\n',
            "script.sh": '#!/bin/sh\napi_key="ShellSecret999"\n',
        }
        for fname, content in samples.items():
            with open(os.path.join(tmp, fname), "w", encoding="utf-8") as f:
                f.write(content)

        results = run_analysis(tmp, AnalysisConfig(target_directory=tmp, active_analyzers=["security"]))
        issues = results["Security"]["issues"]
        scanned_files = {os.path.basename(i["file"]) for i in issues if i["rule"] == "SEC001"}
        for fname in samples:
            assert fname in scanned_files, f"Expected {fname} to be scanned by default, got {scanned_files}"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

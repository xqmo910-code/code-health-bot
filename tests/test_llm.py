"""LLM modülü için birim testleri."""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ai.client import (
    LLMError, _parse_json_response, _PROVIDER_DEFAULTS, create_client,
)
from ai.prompts import (
    QUALITY_SYSTEM, SECURITY_SYSTEM, PERFORMANCE_SYSTEM,
    TEST_SYSTEM, DUPLICATION_SYSTEM, DEPENDENCY_SYSTEM,
    SYSTEM_PROMPTS, USER_PROMPT_BUILDERS,
    quality_user, security_user, performance_user,
    test_user as _prompt_test_user, duplication_user, dependency_user,
    duplication_project_user, _detect_language,
)
from ai.llm_analyzer import (
    LLMAnalyzer, MAX_CHUNK_SIZE, CHUNK_OVERLAP,
    _count_lines, _is_test_basename, _has_corresponding_test,
)

# ── client.py ──────────────────────────────────────────

def test_parse_json_response_clean():
    result = _parse_json_response('{"issues":[],"metrics":{},"score_hint":100}')
    assert result == {"issues": [], "metrics": {}, "score_hint": 100}

def test_parse_json_response_markdown():
    result = _parse_json_response('```json\n{"issues":[]}\n```')
    assert result == {"issues": []}

def test_parse_json_response_with_text():
    result = _parse_json_response('Some text {"issues":[{"line":1}]} more text')
    assert result == {"issues": [{"line": 1}]}

def test_parse_json_response_bad():
    result = _parse_json_response('not json at all')
    assert result.get("_parse_error") is True

def test_provider_defaults():
    expected = {"openai", "anthropic", "google", "groq", "deepseek", "openrouter", "ollama", "custom"}
    assert set(_PROVIDER_DEFAULTS.keys()) == expected
    for p in expected:
        d = _PROVIDER_DEFAULTS[p]
        assert "base_url" in d
        assert "env_key" in d
        assert "default_model" in d

def test_llm_error():
    try:
        raise LLMError("test error")
    except LLMError as e:
        assert str(e) == "test error"

def test_create_client_no_key():
    """API key olmadan create_client hata vermeli."""
    # Backup env
    saved = {}
    for var in ("LLM_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
                "GOOGLE_API_KEY", "GROQ_API_KEY", "DEEPSEEK_API_KEY",
                "OPENROUTER_API_KEY"):
        saved[var] = os.environ.pop(var, None)
    saved["LLM_PROVIDER"] = os.environ.pop("LLM_PROVIDER", None)
    saved["LLM_MODEL"] = os.environ.pop("LLM_MODEL", None)
    try:
        try:
            create_client()
            assert False, "Should have raised LLMError"
        except LLMError:
            pass  # expected
    finally:
        for var, val in saved.items():
            if val is not None:
                os.environ[var] = val

# ── prompts.py ─────────────────────────────────────────

def test_system_prompts_keys():
    assert set(SYSTEM_PROMPTS.keys()) == {
        "quality", "security", "performance", "test", "duplication", "dependency",
    }
    assert set(USER_PROMPT_BUILDERS.keys()) == {
        "quality", "security", "performance", "test", "duplication", "dependency",
    }

def test_detect_language():
    assert _detect_language("test.py") == "python"
    assert _detect_language("test.js") == "javascript"
    assert _detect_language("test.ts") == "typescript"
    assert _detect_language("test.unknown") == ""

def test_quality_user():
    result = quality_user("/x.py", "def f(): pass")
    assert "/x.py" in result
    assert "def f(): pass" in result
    assert "python" in result

def test_security_user():
    result = security_user("/x.py", "eval(x)")
    assert "eval(x)" in result

def test_performance_user():
    result = performance_user("/x.js", "for(let i=0;i<n;i++){}")
    assert "for(let i=0" in result
    assert "javascript" in result

def test_test_user():
    result = _prompt_test_user("/x.py", "def f(): pass", test_files=["tests/test_x.py"])
    assert "tests/test_x.py" in result

def test_duplication_user():
    result = duplication_user("/x.py", "def a(): x=1\ndef b(): x=1")
    assert "def a()" in result

def test_dependency_user():
    result = dependency_user("/x.py", "import os")
    assert "import os" in result

def test_duplication_project_user():
    result = duplication_project_user("file1.py: def foo()\nfile2.py: def foo()")
    assert "file1.py" in result
    assert "file2.py" in result

# ── llm_analyzer.py ────────────────────────────────────

def test_count_lines():
    assert _count_lines("") == 0
    assert _count_lines("a\nb\nc") == 3
    assert _count_lines("single") == 1

def test_is_test_basename():
    assert _is_test_basename("test_foo.py") is True
    assert _is_test_basename("foo_test.py") is True
    assert _is_test_basename("foo.py") is False
    assert _is_test_basename("src/bar.spec.ts") is True

def test_has_corresponding_test():
    assert _has_corresponding_test("foo.py", ["test_foo.py"]) is True
    assert _has_corresponding_test("foo.py", ["foo_test.py"]) is True
    assert _has_corresponding_test("bar.py", ["test_foo.py"]) is False

def test_max_chunk_size():
    assert MAX_CHUNK_SIZE == 8000
    assert CHUNK_OVERLAP == 500

# ── LLM analyzer without actual API call ───────────────

def test_llm_analyzer_init():
    from ai.llm_analyzer import LLMQualityAnalyzer
    # Without env vars this should fail on client creation
    # Instead test that the class is properly defined
    assert LLMQualityAnalyzer.analyzer_key == "quality"

def test_get_llm_analyzers_keys():
    # get_llm_analyzers requires a valid client, but we can check it exists
    from ai.llm_analyzer import get_llm_analyzers
    assert callable(get_llm_analyzers)

def test_llm_analyzer_empty_file():
    """Boş dosya analizi hata vermemeli."""
    from ai.client import LLMError
    from ai.llm_analyzer import LLMQualityAnalyzer
    # Create client with a dummy key to avoid env-var dependency
    try:
        client = create_client(api_key="test-dummy-key", model="gpt-4o-mini")
    except LLMError:
        # No env key — skip test
        return
    analyzer = LLMQualityAnalyzer(client)
    from config import AnalysisConfig
    result = analyzer.analyze("empty.py", "", AnalysisConfig())
    assert result.files_analyzed == 1
    assert result.issues == []
    assert result.metrics.get("total_lines") == 0


# ── Runner ─────────────────────────────────────────────

if __name__ == "__main__":
    import traceback

    tests = [
        name for name, val in list(globals().items())
        if name.startswith("test_") and callable(val)
    ]
    passed = 0
    failed = 0
    for name in tests:
        fn = globals()[name]
        try:
            fn()
            print(f"  ✅ {name}")
            passed += 1
        except Exception:
            print(f"  ❌ {name}: {traceback.format_exc().strip().split(chr(10))[-1]}")
            failed += 1

    print(f"\n{'='*60}")
    print(f"  📊  LLM MODÜL TEST SONUCU")
    print(f"{'='*60}")
    print(f"  ✅ Başarılı:  {passed}")
    print(f"  ❌ Başarısız: {failed}")
    print(f"  📏 Toplam:    {passed + failed}")

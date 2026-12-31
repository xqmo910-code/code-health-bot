"""Config ile ilgili testler — oluşturma, yükleme, otomatik, doğrulama."""

import json
import os
import shutil
import tempfile


def test_config_creation():
    from config import AnalysisConfig
    cfg = AnalysisConfig()
    assert len(cfg.extensions) > 0
    assert len(cfg.exclude_dirs) > 0
    assert len(cfg.active_analyzers) == 6
    assert cfg.max_file_size == 25 * 1024 * 1024
    assert cfg.quality.max_function_lines == 50
    assert cfg.quality.max_complexity == 10


def test_config_sub_configs():
    from config import AnalysisConfig
    cfg = AnalysisConfig()
    assert hasattr(cfg, 'quality')
    assert hasattr(cfg, 'security')
    assert hasattr(cfg, 'performance')
    assert hasattr(cfg, 'duplication')
    assert hasattr(cfg, 'test')
    assert hasattr(cfg, 'dependency')
    assert cfg.duplication.similarity_threshold == 0.85


def test_config_json_load():
    """JSON yapılandırma dosyası yükleme."""
    from config import AnalysisConfig, apply_config_file, load_config_file

    tmp = tempfile.mkdtemp()
    try:
        cfg_path = os.path.join(tmp, '.codehealth.json')
        data = {
            'fail_on': 'high',
            'parallel': 4,
            'quality': {
                'max_function_lines': 30,
                'max_complexity': 8,
            },
        }
        with open(cfg_path, 'w') as f:
            json.dump(data, f)

        loaded = load_config_file(cfg_path)
        assert loaded['fail_on'] == 'high'
        assert loaded['parallel'] == 4

        config = AnalysisConfig()
        config = apply_config_file(config, loaded)
        assert config.fail_on == 'high'
        assert config.parallel == 4
        assert config.quality.max_function_lines == 30
        assert config.quality.max_complexity == 8
        # diğerleri varsayılan kalmalı
        assert config.quality.max_parameters == 5
    finally:
        shutil.rmtree(tmp)


def test_config_auto_load():
    """Proje dizininde .codehealth.json varsa otomatik yükleme."""
    from config import AnalysisConfig, apply_config_file, auto_load_config, load_config_file

    tmp = tempfile.mkdtemp()
    try:
        cfg_path = os.path.join(tmp, '.codehealth.json')
        with open(cfg_path, 'w') as f:
            json.dump({'fail_on': 'medium'}, f)

        found = auto_load_config(tmp)
        assert found is not None
        assert found.endswith('.codehealth.json')

        loaded = load_config_file(found)
        config = AnalysisConfig()
        config = apply_config_file(config, loaded)
        assert config.fail_on == 'medium'
    finally:
        shutil.rmtree(tmp)


def test_config_auto_load_none():
    """Yapılandırma dosyası yoksa None dönmeli."""
    from config import auto_load_config
    tmp = tempfile.mkdtemp()
    try:
        assert auto_load_config(tmp) is None
    finally:
        shutil.rmtree(tmp)


def test_config_invalid_yaml():
    """Yanlış uzantılı dosya ValueError fırlatmalı."""
    from config import load_config_file
    tmp = tempfile.mkdtemp()
    try:
        bad_path = os.path.join(tmp, 'config.xml')
        with open(bad_path, 'w') as f:
            f.write("<config/>")
        try:
            load_config_file(bad_path)
            raise AssertionError("Should have raised ValueError")
        except ValueError:
            pass
    finally:
        shutil.rmtree(tmp)


def test_config_toml_load():
    """TOML yapılandırma dosyası yükleme."""
    from config import AnalysisConfig, apply_config_file, load_config_file

    tmp = tempfile.mkdtemp()
    try:
        cfg_path = os.path.join(tmp, '.codehealth.toml')
        with open(cfg_path, 'w') as f:
            f.write('fail_on = "high"\nparallel = 4\n\n'
                    '[quality]\nmax_function_lines = 30\n')

        loaded = load_config_file(cfg_path)
        assert loaded['fail_on'] == 'high'
        assert loaded['parallel'] == 4

        config = AnalysisConfig()
        config = apply_config_file(config, loaded)
        assert config.fail_on == 'high'
        assert config.parallel == 4
        assert config.quality.max_function_lines == 30
    finally:
        shutil.rmtree(tmp)

"""Engine ve metrik testleri."""


def test_asymptotic_score():
    """Asimptotik skor formülü doğru sonuç üretmeli."""
    from utils.metrics import SEVERITY_WEIGHTS, calculate_asymptotic_score

    # Sıfır ceza → 100.0
    assert calculate_asymptotic_score(10, 0) == 100.0

    # Kritik ceza (25) tek dosyada → belirgin düşüş
    score = calculate_asymptotic_score(1, 25)
    assert 20 < score < 80, f"Unexpected score: {score}"

    # Çok ceza → minimum 1.0
    score = calculate_asymptotic_score(1, 9999)
    assert score == 1.0

    # Ağırlıklar tutarlı
    assert SEVERITY_WEIGHTS['critical'] == 25
    assert SEVERITY_WEIGHTS['high'] == 15
    assert SEVERITY_WEIGHTS['info'] == 1


def test_asymptotic_score_consistency():
    """AnalysisResult.score ve engine._calculate_score aynı sonucu üretmeli."""
    from analyzers import AnalysisResult, Issue, IssueCategory, Severity
    from engine import _calculate_score

    result = AnalysisResult(analyzer_name="Test")
    result.files_analyzed = 5
    result.add_issue(Issue("a.py", 1, severity=Severity.HIGH,
                          category=IssueCategory.QUALITY, rule_id="Q001"))
    result.add_issue(Issue("a.py", 10, severity=Severity.MEDIUM,
                          category=IssueCategory.QUALITY, rule_id="Q002"))

    combined = {
        'issues': [i.to_dict() for i in result.issues],
        'files_analyzed': 5,
    }
    assert result.score == _calculate_score(combined)


def test_engine_create_combined():
    """_create_combined_result doğru yapı oluşturmalı."""
    from engine import _create_combined_result
    combined = _create_combined_result("Quality")
    assert combined['analyzer'] == "Quality"
    assert combined['score'] == 0
    assert combined['issues'] == []
    assert combined['files_analyzed'] == 0


def test_engine_merge_file_result():
    """_merge_file_result sonuçları doğru birleştirmeli."""
    from analyzers import AnalysisResult, Issue, IssueCategory, Severity
    from engine import _create_combined_result, _merge_file_result

    combined = _create_combined_result("Quality")
    file_result = AnalysisResult(analyzer_name="Quality")
    file_result.files_analyzed = 1
    file_result.execution_time = 0.1
    file_result.add_issue(Issue("a.py", 1, severity=Severity.HIGH,
                               category=IssueCategory.QUALITY, rule_id="Q001"))
    file_result.add_metric("total_issues", 1)

    _merge_file_result(combined, file_result)
    assert combined['files_analyzed'] == 1
    assert len(combined['issues']) == 1
    assert combined['issues'][0]['severity'] == 'high'

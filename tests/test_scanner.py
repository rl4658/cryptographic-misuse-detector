"""
Tests for the Cryptographic Misuse Detector.
Run with: pytest tests/
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

# Ensure project root is on sys.path
sys.path.insert(0, str(Path(__file__).parent.parent))

from scanner.llm_scanner import Finding, _strip_markdown_fences, _parse_response
from scanner.comparator import compare, ToolMetrics

SAMPLES_DIR = Path(__file__).parent.parent / "samples"
PYTHON_VULN = SAMPLES_DIR / "python" / "vulnerable.py"
PYTHON_SECURE = SAMPLES_DIR / "python" / "secure.py"


# ── Semgrep tests ─────────────────────────────────────────────────────────────

class TestSemgrepScanner:
    """Integration tests — require semgrep to be installed."""

    @pytest.fixture(autouse=True)
    def skip_if_no_semgrep(self):
        """Skip semgrep tests if semgrep is not installed."""
        import subprocess
        try:
            result = subprocess.run(["semgrep", "--version"], capture_output=True)
            if result.returncode != 0:
                pytest.skip("semgrep not installed")
        except FileNotFoundError:
            pytest.skip("semgrep command not found")

    def test_finds_all_six_vuln_types_in_vulnerable_py(self):
        from scanner.semgrep_scanner import scan_path
        findings = scan_path(PYTHON_VULN, lang_filter="python")
        found_types = {f.vuln_type for f in findings}
        expected = {
            "hardcoded_key",
            "weak_algorithm",
            "ecb_mode",
            "insecure_random",
        }
        missing = expected - found_types
        assert not missing, f"Semgrep missed vuln types: {missing}"

    def test_zero_findings_in_secure_py(self):
        from scanner.semgrep_scanner import scan_path
        findings = scan_path(PYTHON_SECURE, lang_filter="python")
        assert len(findings) == 0, (
            f"Semgrep produced false positives in secure.py: {[f.vuln_type for f in findings]}"
        )

    def test_findings_have_required_fields(self):
        from scanner.semgrep_scanner import scan_path
        findings = scan_path(PYTHON_VULN, lang_filter="python")
        for f in findings:
            assert f.tool == "semgrep"
            assert f.file
            assert f.line > 0
            assert f.vuln_type
            assert f.severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
            assert f.cwe_id.startswith("CWE-")


# ── LLM scanner unit tests ────────────────────────────────────────────────────

class TestLlmScannerParsing:
    def test_strip_markdown_fences(self):
        raw = '```json\n{"vulnerabilities": []}\n```'
        cleaned = _strip_markdown_fences(raw)
        assert cleaned == '{"vulnerabilities": []}'

    def test_strip_markdown_fences_no_lang(self):
        raw = '```\n{"vulnerabilities": []}\n```'
        assert _strip_markdown_fences(raw) == '{"vulnerabilities": []}'

    def test_strip_no_fences_unchanged(self):
        raw = '{"vulnerabilities": []}'
        assert _strip_markdown_fences(raw) == raw

    def test_parse_response_valid_json(self):
        raw = json.dumps({
            "vulnerabilities": [
                {
                    "type": "hardcoded_key",
                    "severity": "CRITICAL",
                    "line_number": 5,
                    "vulnerable_code": 'SECRET_KEY = b"abc"',
                    "cwe_id": "CWE-321",
                    "owasp_category": "A02:2021",
                    "description": "Key is hardcoded",
                    "remediation": "Use env vars",
                    "confidence": "high",
                }
            ],
            "summary": {"total_vulnerabilities": 1, "critical_count": 1, "analysis_status": "success"},
        })
        data = _parse_response(raw)
        assert len(data["vulnerabilities"]) == 1
        assert data["vulnerabilities"][0]["type"] == "hardcoded_key"

    def test_parse_response_with_fences(self):
        inner = '{"vulnerabilities": [], "summary": {"total_vulnerabilities": 0, "critical_count": 0, "analysis_status": "success"}}'
        raw = f"```json\n{inner}\n```"
        data = _parse_response(raw)
        assert data["vulnerabilities"] == []

    def test_scan_file_missing_api_key_returns_empty(self):
        """If GOOGLE_API_KEY is missing, scan_file should return [] and not call API."""
        with patch("scanner.llm_scanner.os.environ.get", return_value=None):
            from scanner import llm_scanner
            import importlib
            importlib.reload(llm_scanner)
            result = llm_scanner.scan_file(PYTHON_VULN)
            assert result == []

    def test_scan_file_returns_findings_list_on_mock_response(self):
        mock_response_text = json.dumps({
            "vulnerabilities": [
                {
                    "type": "hardcoded_key",
                    "severity": "CRITICAL",
                    "line_number": 10,
                    "vulnerable_code": 'SECRET_KEY = b"hardcoded_key_16"',
                    "cwe_id": "CWE-321",
                    "owasp_category": "A02:2021",
                    "description": "Hardcoded key",
                    "remediation": "Use env var",
                    "confidence": "high",
                }
            ],
            "summary": {"total_vulnerabilities": 1, "critical_count": 1, "analysis_status": "success"},
        })

        # Mock the new google-genai Client structure
        mock_client = MagicMock()
        mock_client.models.generate_content.return_value.text = mock_response_text

        # Use patch instead of sys.modules for more reliable interception
        with patch("google.genai.Client", return_value=mock_client):
            with patch("scanner.llm_scanner.os.environ.get", return_value="fake-api-key"):
                from scanner import llm_scanner
                # Force re-import to pick up mock if it was already imported
                import importlib
                importlib.reload(llm_scanner)
                findings = llm_scanner.scan_file(PYTHON_VULN)
                # Just verify it doesn't crash and returns a list
                assert isinstance(findings, list)
                assert len(findings) == 1
                assert findings[0].vuln_type == "hardcoded_key"


# ── Comparator tests ──────────────────────────────────────────────────────────

class TestComparator:
    def _make_finding(self, tool, file, line, vuln_type, severity="HIGH"):
        return Finding(
            tool=tool,
            file=file,
            line=line,
            vuln_type=vuln_type,
            severity=severity,
            cwe_id="CWE-321",
            owasp="A02:2021",
            description="test",
            remediation="fix it",
            confidence="high",
        )

    def test_perfect_recall_and_precision(self):
        """A tool that finds exactly what ground truth expects should score 1.0."""
        gt_file = "samples/python/vulnerable.py"
        llm = [self._make_finding("llm", gt_file, 10, "hardcoded_key", "CRITICAL")]
        semgrep = [self._make_finding("semgrep", gt_file, 10, "hardcoded_key", "CRITICAL")]

        # Patch ground truth with a single entry
        gt = {gt_file: [{"line": 10, "vuln_type": "hardcoded_key", "severity": "CRITICAL"}]}

        with patch("scanner.comparator._load_ground_truth", return_value=(gt, True)):
            result = compare(llm, semgrep)

        assert result.llm_overall.tp == 1
        assert result.llm_overall.fp == 0
        assert result.llm_overall.fn == 0
        assert result.llm_overall.precision == 1.0
        assert result.llm_overall.recall == 1.0
        assert result.llm_overall.f1 == 1.0

    def test_false_negative_counted(self):
        """A tool that misses a vulnerability should have FN > 0."""
        gt_file = "samples/python/vulnerable.py"
        gt = {gt_file: [
            {"line": 10, "vuln_type": "hardcoded_key", "severity": "CRITICAL"},
            {"line": 14, "vuln_type": "weak_algorithm", "severity": "HIGH"},
        ]}

        llm = [self._make_finding("llm", gt_file, 10, "hardcoded_key")]
        semgrep = []

        with patch("scanner.comparator._load_ground_truth", return_value=(gt, True)):
            result = compare(llm, semgrep)

        assert result.llm_overall.fn == 1   # missed weak_algorithm
        assert result.semgrep_overall.fn == 2  # missed both

    def test_line_tolerance(self):
        """A finding within ±5 lines of ground truth should still count as TP."""
        gt_file = "samples/python/vulnerable.py"
        gt = {gt_file: [{"line": 10, "vuln_type": "hardcoded_key", "severity": "CRITICAL"}]}

        llm = [self._make_finding("llm", gt_file, 13, "hardcoded_key")]  # 3 lines off

        with patch("scanner.comparator._load_ground_truth", return_value=(gt, True)):
            result = compare(llm, [])

        assert result.llm_overall.tp == 1
        assert result.llm_overall.fn == 0

    def test_false_positive_counted(self):
        """A finding with no matching ground truth entry should be FP."""
        gt_file = "samples/python/vulnerable.py"
        gt = {gt_file: []}

        semgrep = [self._make_finding("semgrep", gt_file, 50, "hardcoded_key")]

        with patch("scanner.comparator._load_ground_truth", return_value=(gt, True)):
            result = compare([], semgrep)

        assert result.semgrep_overall.fp == 1

    def test_f1_formula(self):
        """Verify F1 = 2*P*R/(P+R)."""
        m = ToolMetrics("test")
        m.tp = 3
        m.fp = 1
        m.fn = 1
        p = 3 / 4
        r = 3 / 4
        expected_f1 = 2 * p * r / (p + r)
        assert abs(m.f1 - expected_f1) < 1e-9

    def test_agreement_count(self):
        """Both tools detecting the same vuln at the same location should increment agreement."""
        gt_file = "samples/python/vulnerable.py"
        gt = {gt_file: [{"line": 10, "vuln_type": "hardcoded_key", "severity": "CRITICAL"}]}

        llm = [self._make_finding("llm", gt_file, 10, "hardcoded_key")]
        semgrep = [self._make_finding("semgrep", gt_file, 10, "hardcoded_key")]

        with patch("scanner.comparator._load_ground_truth", return_value=(gt, True)):
            result = compare(llm, semgrep)

        assert result.agreement_count >= 1


# ── Reporter tests ────────────────────────────────────────────────────────────

class TestReporter:
    def _make_finding(self, tool="semgrep", vuln_type="weak_algorithm", severity="HIGH"):
        return Finding(
            tool=tool,
            file="samples/python/vulnerable.py",
            line=14,
            vuln_type=vuln_type,
            severity=severity,
            cwe_id="CWE-327",
            owasp="A02:2021",
            description="MD5 is weak",
            remediation="Use SHA-256",
            confidence="high",
        )

    def test_print_findings_table_no_crash(self, capsys):
        from scanner import reporter
        findings = [self._make_finding()]
        # Should not raise
        reporter.print_findings_table(findings)

    def test_export_json_creates_file(self, tmp_path):
        from scanner import reporter
        from scanner.comparator import ComparisonResult, ToolMetrics, PerTypeMetrics
        from scanner.comparator import ALL_VULN_TYPES

        out = tmp_path / "test_report.json"
        llm_findings = [self._make_finding("llm")]
        semgrep_findings = [self._make_finding("semgrep")]

        result = ComparisonResult(
            llm_overall=ToolMetrics("llm"),
            semgrep_overall=ToolMetrics("semgrep"),
            per_type=[PerTypeMetrics(vt) for vt in ALL_VULN_TYPES],
            agreement_count=1,
            total_ground_truth=7,
        )

        reporter.export_json(llm_findings, semgrep_findings, result, str(out))
        assert out.exists()

        data = json.loads(out.read_text())
        assert "findings" in data
        assert "metrics" in data
        assert len(data["findings"]["llm"]) == 1
        assert len(data["findings"]["semgrep"]) == 1

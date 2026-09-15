import json
from pathlib import Path

from threat_to_detection.cli import analyze_capec_command, build_analyze_capec_parser
from threat_to_detection.collectors.capec import CapecDataset
from threat_to_detection.mappers.cwe_to_capec import map_cwe_to_capec, map_cwes_to_capec
from threat_to_detection.models.vulnerability import Vulnerability
from threat_to_detection.services.capec_mapping import (
    analyze_capec_mappings,
    render_report,
    render_unresolved_review,
)

FIXTURE = Path(__file__).parent / "fixtures/capec/attack_patterns.xml"
EXPANDED_FIXTURE = Path(__file__).parent / "fixtures/capec/expanded_attack_patterns.xml"


def test_capec_xml_is_normalized_and_indexed_by_cwe() -> None:
    dataset = CapecDataset.from_xml(FIXTURE)

    patterns = map_cwe_to_capec("CWE-79", dataset)
    assert [pattern.capec_id for pattern in patterns] == ["CAPEC-100", "CAPEC-101"]
    assert patterns[0].related_weaknesses == ("CWE-79", "CWE-89")
    assert patterns[0].description == "An example attack pattern."


def test_cwe_mapping_supports_zero_and_one_match() -> None:
    dataset = CapecDataset.from_xml(FIXTURE)
    result = map_cwes_to_capec(("CWE-79", "CWE-89", "CWE-999"), dataset)

    assert len(result["CWE-79"]) == 2
    assert [pattern.capec_id for pattern in result["CWE-89"]] == ["CAPEC-100"]
    assert result["CWE-999"] == ()


def test_capec_parser_extracts_official_fields_and_completes_relationships() -> None:
    dataset = CapecDataset.from_xml(EXPANDED_FIXTURE)

    parent = dataset.for_capec("CAPEC-200")
    child = dataset.for_capec("CAPEC-201")
    assert parent is not None
    assert child is not None
    assert dataset.for_capec("CAPEC-203") is None
    assert [pattern.capec_id for pattern in dataset.deprecated_patterns] == ["CAPEC-203"]
    assert parent.attack_ids == ("T1548",)
    assert [
        mapping.entry_id
        for mapping in parent.taxonomy_mappings
        if mapping.taxonomy_name == "ATTACK"
    ] == [
        "T1548",
        "T1548",
    ]
    assert parent.taxonomy_mappings[2].entry_name == "Example"
    assert parent.child_capec_ids == ("CAPEC-201",)
    assert child.parent_capec_ids == ("CAPEC-200",)
    assert child.related_weaknesses == ("CWE-79",)
    assert child.prerequisites == (
        "Input is controlled by the attacker.",
        "The target parses the input.",
    )
    assert child.execution_flow[0].step == "1"
    assert child.execution_flow[0].phase == "Explore"
    assert child.execution_flow[0].techniques == (
        "Inspect the target interface.",
        "Submit a test value.",
    )


def test_capec_mapping_classifies_direct_inherited_and_unresolved() -> None:
    dataset = CapecDataset.from_xml(EXPANDED_FIXTURE)
    analysis = analyze_capec_mappings(
        dataset,
        (Vulnerability(cve_id="CVE-TEST", product="fixture", cwes=("CWE-79",)),),
    )
    records = {record.pattern.capec_id: record for record in analysis.records}

    assert records["CAPEC-200"].mapping_status == "direct"
    assert records["CAPEC-200"].direct_attack_ids == ("T1548",)
    assert records["CAPEC-201"].mapping_status == "inherited"
    assert records["CAPEC-201"].inherited_attack_ids == ("T1548",)
    assert records["CAPEC-202"].mapping_status == "unresolved"
    assert records["CAPEC-201"].reachable_from_evaluation_cves is True
    assert records["CAPEC-200"].reachable_from_evaluation_cves is False
    assert analysis.to_mapping()["summary"]["all_capec"]["counts"] == {
        "direct": 1,
        "inherited": 1,
        "unresolved": 1,
    }


def test_unresolved_review_contains_editable_human_review_fields() -> None:
    analysis = analyze_capec_mappings(CapecDataset.from_xml(EXPANDED_FIXTURE))

    review = render_unresolved_review(analysis)

    assert "## CAPEC-202: Unresolved Pattern" in review
    assert "### 説明" in review
    assert "### 人手レビュー" in review
    assert "- 判定: ` `" in review


def test_unresolved_review_preserves_human_fields_during_regeneration() -> None:
    analysis = analyze_capec_mappings(CapecDataset.from_xml(EXPANDED_FIXTURE))
    existing = render_unresolved_review(analysis).replace(
        "- 判定: ` `\n- 理由:\n  - ",
        "- 判定: `ambiguous`\n- 理由:\n  - 人手確認: 実装条件が不足している。\n"
        "  - reason category: `context`",
        1,
    )

    regenerated = render_unresolved_review(analysis, existing_review=existing)

    assert "- 判定: `ambiguous`" in regenerated
    assert "人手確認: 実装条件が不足している。" in regenerated
    assert "reason category: `context`" in regenerated
    assert "Pattern without an official mapping." in regenerated


def test_report_uses_selection_size_review_path_and_zero_safe_totals() -> None:
    analysis = analyze_capec_mappings(CapecDataset.from_xml(EXPANDED_FIXTURE), ())
    report = render_report(analysis)

    assert "## 選択集合から到達したCAPEC" in report
    assert "[人間向けレビュー正本](evaluations/capec-attack-review.md)" in report
    assert "[こちら](evaluations/capec-attack-review-analysis.md)" in report
    assert "| 合計 | 0 | 0.00% |" in report


def test_analyze_capec_defaults_to_canonical_review_and_preserves_it(
    tmp_path: Path,
    monkeypatch,
) -> None:
    selection = tmp_path / "selection.json"
    selection.write_text(
        json.dumps(
            {
                "selected": [
                    {
                        "cve_id": "CVE-TEST",
                        "product": "fixture",
                        "cwes": ["CWE-79"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    canonical = tmp_path / "evaluations/capec-attack-review.md"
    canonical.parent.mkdir()
    canonical_content = "# 人間向けレビュー正本\n\n30件の判定・候補・理由\n"
    canonical.write_text(canonical_content, encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    status = analyze_capec_command(
        [
            "--selection",
            str(selection),
            "--capec-path",
            str(EXPANDED_FIXTURE),
            "--offline",
        ]
    )

    assert status == 0
    assert canonical.read_text(encoding="utf-8") == canonical_content
    assert not list((tmp_path / "evaluations").glob("*unresolved-review.md"))
    report = (tmp_path / "evaluations/capec-attack-report.md").read_text(encoding="utf-8")
    assert "[人間向けレビュー正本](capec-attack-review.md)" in report


def test_analyze_capec_parser_uses_canonical_review_path() -> None:
    args = build_analyze_capec_parser().parse_args([])

    assert args.unresolved_review == "evaluations/capec-attack-review.md"


def test_analyze_capec_command_writes_all_artifacts(tmp_path: Path) -> None:
    selection = tmp_path / "selection.json"
    selection.write_text(
        json.dumps(
            {
                "selected": [
                    {
                        "cve_id": "CVE-TEST",
                        "product": "fixture",
                        "cwes": ["CWE-79"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    output = tmp_path / "artifacts"

    status = analyze_capec_command(
        [
            "--selection",
            str(selection),
            "--capec-path",
            str(EXPANDED_FIXTURE),
            "--offline",
            "--output-json",
            str(output / "all.json"),
            "--output-csv",
            str(output / "all.csv"),
            "--reachable-json",
            str(output / "reachable.json"),
            "--reachable-csv",
            str(output / "reachable.csv"),
            "--unresolved-review",
            str(output / "review.md"),
            "--report",
            str(output / "report.md"),
        ]
    )

    assert status == 0
    document = json.loads((output / "all.json").read_text(encoding="utf-8"))
    reachable = json.loads((output / "reachable.json").read_text(encoding="utf-8"))
    assert len(document["records"]) == 3
    assert document["deprecated"]["population"] == 1
    assert [item["capec_id"] for item in reachable["records"]] == ["CAPEC-201"]
    report = (output / "report.md").read_text(encoding="utf-8")
    assert "## CVE 1件から到達したCAPEC" in report
    assert "[人間向けレビュー正本](review.md)" in report
    assert {path.name for path in output.iterdir()} == {
        "all.json",
        "all.csv",
        "reachable.json",
        "reachable.csv",
        "review.md",
        "report.md",
    }

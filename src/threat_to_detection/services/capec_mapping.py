"""CAPEC official ATT&CK mapping analysis and human-review artifacts."""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass
from typing import Any, Iterable

from threat_to_detection.collectors.capec import CapecDataset
from threat_to_detection.mappers.cwe_to_capec import map_cwe_to_capec
from threat_to_detection.models.capec import CapecAttackPattern, CapecMappingStatus
from threat_to_detection.models.vulnerability import Vulnerability

MAPPING_SOURCE = "CAPEC公式ATT&CK Taxonomy Mapping"
CAPEC_HUMAN_REVIEW_PATH = "evaluations/capec-attack-review.md"
STATUS_LABELS = {
    "direct": "直接Mapping",
    "inherited": "親CAPECから継承",
    "unresolved": "未解決",
}
CSV_FIELDS = (
    "capec_id",
    "name",
    "status",
    "related_cwe_ids",
    "direct_attack_ids",
    "parent_capec_ids",
    "inherited_attack_ids",
    "mapping_status",
    "reachable_from_evaluation_cves",
    "child_capec_ids",
    "description",
    "prerequisites",
    "execution_flow",
    "taxonomy_mappings",
    "source_capec_id",
    "source_capec_ids",
)


@dataclass(frozen=True)
class CapecMappingRecord:
    """One CAPEC pattern with official mapping and reachability metadata."""

    pattern: CapecAttackPattern
    direct_attack_ids: tuple[str, ...]
    inherited_attack_ids: tuple[str, ...]
    mapping_status: CapecMappingStatus
    source_capec_ids: tuple[str, ...]
    reachable_from_evaluation_cves: bool = False

    @property
    def attack_ids(self) -> tuple[str, ...]:
        """Return the official IDs usable for this pattern's classification."""

        return self.direct_attack_ids or self.inherited_attack_ids

    def to_mapping(
        self,
        *,
        sibling_capec_ids: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        pattern = self.pattern
        return {
            "capec_id": pattern.capec_id,
            "name": pattern.name,
            "status": pattern.status,
            "related_cwe_ids": list(pattern.related_weaknesses),
            "direct_attack_ids": list(self.direct_attack_ids),
            "parent_capec_ids": list(pattern.parent_capec_ids),
            "inherited_attack_ids": list(self.inherited_attack_ids),
            "mapping_status": self.mapping_status,
            "reachable_from_evaluation_cves": self.reachable_from_evaluation_cves,
            "child_capec_ids": list(pattern.child_capec_ids),
            "sibling_capec_ids": list(sibling_capec_ids),
            "description": pattern.description,
            "prerequisites": list(pattern.prerequisites),
            "execution_flow": [step.model_dump(mode="json") for step in pattern.execution_flow],
            "taxonomy_mappings": [
                mapping.model_dump(mode="json") for mapping in pattern.taxonomy_mappings
            ],
            "source_capec_id": self.source_capec_ids[0] if self.source_capec_ids else None,
            "source_capec_ids": list(self.source_capec_ids),
            "mapping_source": MAPPING_SOURCE,
        }


@dataclass(frozen=True)
class CapecMappingAnalysis:
    """Full CAPEC classification result for all and reachable scopes."""

    records: tuple[CapecMappingRecord, ...]
    reachable_capec_ids: tuple[str, ...]
    deprecated_patterns: tuple[CapecAttackPattern, ...] = ()
    source: dict[str, Any] | None = None

    @property
    def reachable_records(self) -> tuple[CapecMappingRecord, ...]:
        return tuple(record for record in self.records if record.reachable_from_evaluation_cves)

    def to_mapping(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "analysis": {
                "scope": "active",
                "mapping_source": MAPPING_SOURCE,
                "classification": {
                    "direct": "CAPECパターン自身に1件以上のATT&CK taxonomy mappingがある。",
                    "inherited": (
                        "自身にはなく、親または祖先CAPECに公式mappingがある。"
                    ),
                    "unresolved": "自身と親系譜のいずれにも公式mappingがない。",
                },
            },
            "source": self.source or {},
            "summary": {
                "all_capec": summarize_records(self.records),
                "reachable_from_evaluation_cves": summarize_records(self.reachable_records),
            },
            "deprecated": {
                "population": len(self.deprecated_patterns),
                "capec_ids": [pattern.capec_id for pattern in self.deprecated_patterns],
                "records": [_pattern_snapshot(pattern) for pattern in self.deprecated_patterns],
            },
            "reachable_capec_ids": list(self.reachable_capec_ids),
            "records": [
                record.to_mapping(sibling_capec_ids=self.siblings_for(record.pattern.capec_id))
                for record in self.records
            ],
        }

    def to_reachable_mapping(self) -> dict[str, Any]:
        document = self.to_mapping()
        document["scope"] = "reachable_from_evaluation_cves"
        document["records"] = [
            record.to_mapping(sibling_capec_ids=self.siblings_for(record.pattern.capec_id))
            for record in self.reachable_records
        ]
        document["summary"] = {
            "reachable_from_evaluation_cves": summarize_records(self.reachable_records)
        }
        return document

    def to_csv(self, records: Iterable[CapecMappingRecord] | None = None) -> str:
        values = tuple(records if records is not None else self.records)
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=CSV_FIELDS, lineterminator="\n")
        writer.writeheader()
        for record in values:
            row = record.to_mapping(sibling_capec_ids=self.siblings_for(record.pattern.capec_id))
            writer.writerow(
                {
                    field: _csv_value(row[field])
                    for field in CSV_FIELDS
                }
            )
        return output.getvalue()

    def siblings_for(self, capec_id: str) -> tuple[str, ...]:
        pattern = next(
            (record.pattern for record in self.records if record.pattern.capec_id == capec_id),
            None,
        )
        if pattern is None:
            return ()
        siblings: list[str] = []
        by_id = {record.pattern.capec_id: record.pattern for record in self.records}
        for parent_id in pattern.parent_capec_ids:
            parent = by_id.get(parent_id)
            if parent is None:
                continue
            for child_id in parent.child_capec_ids:
                if child_id != capec_id and child_id not in siblings:
                    siblings.append(child_id)
        return tuple(siblings)


def analyze_capec_mappings(
    dataset: CapecDataset,
    vulnerabilities: Iterable[Vulnerability] = (),
    *,
    source: dict[str, Any] | None = None,
) -> CapecMappingAnalysis:
    """Classify every CAPEC and mark patterns reachable from selected CVEs."""

    reachable_ids = reachable_capec_ids(vulnerabilities, dataset)
    records = tuple(
        _classify_pattern(
            pattern,
            dataset,
            reachable_from_evaluation_cves=pattern.capec_id in reachable_ids,
        )
        for pattern in dataset.patterns
    )
    return CapecMappingAnalysis(
        records=records,
        reachable_capec_ids=tuple(
            pattern.capec_id for pattern in dataset.patterns if pattern.capec_id in reachable_ids
        ),
        deprecated_patterns=dataset.deprecated_patterns,
        source=source,
    )


def reachable_capec_ids(
    vulnerabilities: Iterable[Vulnerability],
    dataset: CapecDataset,
) -> set[str]:
    """Return CAPEC IDs reached through concrete CWE → CAPEC edges."""

    result: set[str] = set()
    for vulnerability in vulnerabilities:
        for cwe_id in vulnerability.cwes:
            result.update(pattern.capec_id for pattern in map_cwe_to_capec(cwe_id, dataset))
    return result


def _classify_pattern(
    pattern: CapecAttackPattern,
    dataset: CapecDataset,
    *,
    reachable_from_evaluation_cves: bool,
) -> CapecMappingRecord:
    direct = pattern.attack_ids
    if direct:
        return CapecMappingRecord(
            pattern=pattern,
            direct_attack_ids=direct,
            inherited_attack_ids=(),
            mapping_status="direct",
            source_capec_ids=(pattern.capec_id,),
            reachable_from_evaluation_cves=reachable_from_evaluation_cves,
        )

    inherited, sources = _inherited_mappings(pattern, dataset)
    return CapecMappingRecord(
        pattern=pattern,
        direct_attack_ids=(),
        inherited_attack_ids=inherited,
        mapping_status="inherited" if inherited else "unresolved",
        source_capec_ids=sources,
        reachable_from_evaluation_cves=reachable_from_evaluation_cves,
    )


def _inherited_mappings(
    pattern: CapecAttackPattern,
    dataset: CapecDataset,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Walk the parent graph and collect mappings from mapped ancestors."""

    queue = list(pattern.parent_capec_ids)
    seen: set[str] = set()
    attack_ids: list[str] = []
    source_ids: list[str] = []
    while queue:
        capec_id = queue.pop(0)
        if capec_id in seen:
            continue
        seen.add(capec_id)
        parent = dataset.for_capec(capec_id)
        if parent is None:
            continue
        if parent.attack_ids:
            if capec_id not in source_ids:
                source_ids.append(capec_id)
            for attack_id in parent.attack_ids:
                if attack_id not in attack_ids:
                    attack_ids.append(attack_id)
        queue.extend(parent.parent_capec_ids)
    return tuple(attack_ids), tuple(source_ids)


def summarize_records(records: Iterable[CapecMappingRecord]) -> dict[str, Any]:
    values = tuple(records)
    population = len(values)
    counts = {
        status: sum(record.mapping_status == status for record in values)
        for status in ("direct", "inherited", "unresolved")
    }
    return {
        "population": population,
        "counts": counts,
        "rates": {
            status: round(counts[status] / population, 6) if population else 0.0
            for status in counts
        },
    }


def render_unresolved_review(
    analysis: CapecMappingAnalysis,
    *,
    existing_review: str | None = None,
) -> str:
    """Render an editable worksheet for explicit non-canonical review outputs."""

    records = [record for record in analysis.records if record.mapping_status == "unresolved"]
    lines = [
        "# CAPEC→ATT&CK 未解決パターン人手レビュー",
        "",
        (
            "このファイルは公式CAPEC taxonomy mappingと親CAPECの探索で"
            "解決できなかった項目のレビュー用です。"
        ),
        "ATT&CK候補や判定は自動補完せず、人手で追記してください。",
        "説明・前提条件・実行フローの本文は、公式CAPECの原文（英語）を保持しています。",
        "",
        f"- 対象件数: {len(records)}",
        "- 判定値: `plausible` / `ambiguous` / `no_reasonable_candidate`",
        "",
    ]
    by_id = {record.pattern.capec_id: record for record in analysis.records}
    for record in records:
        pattern = record.pattern
        sibling_ids = analysis.siblings_for(pattern.capec_id)
        related_ids = (*pattern.parent_capec_ids, *sibling_ids)
        related_mapping_lines = []
        for related_id in related_ids:
            related = by_id.get(related_id)
            if related is None or not related.attack_ids:
                continue
            related_mapping_lines.append(f"{related_id}: {', '.join(related.attack_ids)}")
        lines.extend(
            [
                f"## {pattern.capec_id}: {pattern.name}",
                "",
                f"- 関連CWE: {', '.join(pattern.related_weaknesses) or 'なし'}",
                f"- 親CAPEC: {', '.join(pattern.parent_capec_ids) or 'なし'}",
                f"- 兄弟CAPEC: {', '.join(sibling_ids) or 'なし'}",
                "- 親・兄弟CAPECのATT&CK Mapping:",
                *(f"  - {value}" for value in related_mapping_lines or ["なし"]),
                "",
                "### 説明",
                "",
                pattern.description or "（記載なし）",
                "",
                "### 前提条件",
                "",
                *(f"- {value}" for value in pattern.prerequisites or ("（記載なし）",)),
                "",
                "### 実行フロー",
                "",
                *render_execution_flow(pattern),
                "",
                "### 人手レビュー",
                "",
                "- ATT&CK候補:",
                "  - ",
                "- 判定: ` `",
                "- 理由:",
                "  - ",
                "",
            ]
        )
    rendered = "\n".join(lines)
    return _preserve_human_review_sections(rendered, existing_review)


_CAPEC_SECTION_PATTERN = re.compile(r"(?ms)^## (CAPEC-\d+):.*?(?=^## |\Z)")


def _preserve_human_review_sections(rendered: str, existing: str | None) -> str:
    """Keep only existing human-review blocks when regenerating machine fields."""

    if not existing:
        return rendered
    existing_sections = _extract_human_review_sections(existing)
    if not existing_sections:
        return rendered

    def replace_section(match: re.Match[str]) -> str:
        capec_id = match.group(1)
        block = match.group(0)
        marker = block.find("\n### 人手レビュー\n")
        replacement = existing_sections.get(capec_id)
        if marker < 0 or replacement is None:
            return block
        return block[: marker + 1] + replacement + "\n\n"

    return _CAPEC_SECTION_PATTERN.sub(replace_section, rendered)


def _extract_human_review_sections(document: str) -> dict[str, str]:
    sections: dict[str, str] = {}
    for match in _CAPEC_SECTION_PATTERN.finditer(document):
        block = match.group(0)
        marker = block.find("\n### 人手レビュー\n")
        if marker >= 0:
            sections[match.group(1)] = block[marker + 1 :].rstrip("\n")
    return sections


def render_report(
    analysis: CapecMappingAnalysis,
    *,
    unresolved_review_path: str = CAPEC_HUMAN_REVIEW_PATH,
    review_analysis_path: str = "evaluations/capec-attack-review-analysis.md",
) -> str:
    """Render the machine-result summary and review boundary."""

    all_summary = summarize_records(analysis.records)
    reachable_summary = summarize_records(analysis.reachable_records)
    selection_population = _selection_population(analysis.source)
    selection_label = (
        f"CVE {selection_population}件" if selection_population is not None else "選択集合"
    )
    lines = [
        "# CAPEC→ATT&CK 公式Mapping分析",
        "",
        "CAPEC XMLの`ATTACK` taxonomy mappingとCAPEC親子関係だけを使った、再現可能な分類結果です。",
        "Embedding、LLM、Graph Link Predictionなどの意味的補完は適用していません。",
        "CAPECの説明本文やATT&CK名などの公式項目は原文を保持しています。",
        "",
        "## 全CAPEC",
        "",
        *render_summary_table(all_summary),
        "",
        f"## {selection_label}から到達したCAPEC",
        "",
        f"対象CAPEC: {len(analysis.reachable_records)}件",
        "",
        *render_summary_table(reachable_summary),
        "",
        "## 非推奨CAPEC",
        "",
        f"現行集計から除外した非推奨CAPEC: {len(analysis.deprecated_patterns)}件",
        "",
        "## 分類規則",
        "",
        "- `direct`: 自身のCAPEC XMLにATT&CK taxonomy mappingがある。",
        "- `inherited`: 自身にはなく、親または祖先CAPECに公式mappingがある。",
        "- `unresolved`: 自身と親系譜のいずれにも公式mappingがない。",
        "",
        "## 人手レビュー",
        "",
        f"[人間向けレビュー正本]({unresolved_review_path})へ候補、判定、理由を追記し、",
        "一定数のレビュー後に未接続理由の分類と次の補完方式を決定します。",
        f"レビュー結果の分析と次方式の選定は[こちら]({review_analysis_path})です。",
        "今回の機械処理は意味的な候補生成や人手判断を代行しません。",
        "",
    ]
    return "\n".join(lines)


def render_execution_flow(pattern: CapecAttackPattern) -> list[str]:
    if not pattern.execution_flow:
        return ["- （記載なし）"]
    lines: list[str] = []
    for step in pattern.execution_flow:
        label = f"ステップ {step.step}"
        if step.phase:
            label += f" ({step.phase})"
        lines.append(f"- **{label}**: {step.description or '（記載なし）'}")
        lines.extend(f"  - 手法: {technique}" for technique in step.techniques)
    return lines


def render_summary_table(summary: dict[str, Any]) -> list[str]:
    counts = summary["counts"]
    rates = summary["rates"]
    total_rate = "100.00%" if summary["population"] else "0.00%"
    return [
        "| 状態 | 件数 | 割合 |",
        "|---|---:|---:|",
        *(
            f"| {STATUS_LABELS[status]} | {counts[status]} | {rates[status]:.2%} |"
            for status in ("direct", "inherited", "unresolved")
        ),
        f"| 合計 | {summary['population']} | {total_rate} |",
    ]


def _selection_population(source: dict[str, Any] | None) -> int | None:
    if not isinstance(source, dict):
        return None
    selection = source.get("selection")
    if not isinstance(selection, dict):
        return None
    population = selection.get("population")
    return population if isinstance(population, int) and population >= 0 else None


def _pattern_snapshot(pattern: CapecAttackPattern) -> dict[str, Any]:
    snapshot = pattern.model_dump(mode="json")
    snapshot["related_cwe_ids"] = snapshot.pop("related_weaknesses")
    return snapshot


def _csv_value(value: Any) -> str:
    if isinstance(value, list):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return "" if value is None else str(value)

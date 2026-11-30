"""CAPEC XML acquisition and parsing."""

from __future__ import annotations

from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import urlopen
from xml.etree import ElementTree

from threat_to_detection.models.capec import (
    CapecAttackPattern,
    CapecExecutionStep,
    CapecTaxonomyMapping,
)

CAPEC_XML_URL = "https://capec.mitre.org/data/xml/capec_latest.xml"
CAPEC_XML_SNAPSHOT = "data/capec/capec-3.9.xml"


class CapecDataError(RuntimeError):
    """Raised when CAPEC data cannot be downloaded or parsed."""


class CapecDataset:
    """A parsed CAPEC dataset and its CWE reverse index."""

    def __init__(
        self,
        patterns: tuple[CapecAttackPattern, ...],
        deprecated_patterns: tuple[CapecAttackPattern, ...] = (),
    ) -> None:
        supplied_patterns = tuple(patterns)
        self.patterns = tuple(pattern for pattern in supplied_patterns if not pattern.is_deprecated)
        self.deprecated_patterns = tuple(deprecated_patterns) + tuple(
            pattern for pattern in supplied_patterns if pattern.is_deprecated
        )
        self._by_id = {pattern.capec_id: pattern for pattern in self.patterns}
        self._by_cwe: dict[str, tuple[CapecAttackPattern, ...]] = {}
        for pattern in self.patterns:
            for cwe_id in pattern.related_weaknesses:
                self._by_cwe.setdefault(cwe_id, ())
                self._by_cwe[cwe_id] += (pattern,)

    @classmethod
    def from_xml(cls, path: str | Path) -> "CapecDataset":
        try:
            root = ElementTree.parse(path).getroot()
        except (OSError, ElementTree.ParseError) as error:
            raise CapecDataError(f"Could not parse CAPEC XML: {path}") from error
        patterns = tuple(_parse_pattern(element) for element in _attack_patterns(root))
        active = tuple(pattern for pattern in patterns if not pattern.is_deprecated)
        deprecated = tuple(pattern for pattern in patterns if pattern.is_deprecated)
        active_ids = {pattern.capec_id for pattern in active}
        deprecated_ids = {pattern.capec_id for pattern in deprecated}
        return cls(
            _link_relationships(active, allowed_ids=active_ids),
            _link_relationships(deprecated, allowed_ids=deprecated_ids),
        )

    def for_cwe(self, cwe_id: str) -> tuple[CapecAttackPattern, ...]:
        """Return all CAPEC patterns related to a CWE, or an empty tuple."""
        return self._by_cwe.get(_normalize_cwe(cwe_id), ())

    def for_capec(self, capec_id: str) -> CapecAttackPattern | None:
        """Return one CAPEC pattern by ID, or ``None`` when it is absent."""
        return self._by_id.get(_normalize_capec(capec_id))

    @property
    def all_patterns(self) -> tuple[CapecAttackPattern, ...]:
        """Return active and deprecated patterns, preserving their source groups."""

        return (*self.patterns, *self.deprecated_patterns)


class CapecCollector:
    """Download CAPEC XML and load it as a :class:`CapecDataset`."""

    def __init__(self, url: str = CAPEC_XML_URL, timeout: float = 30.0) -> None:
        self.url = url
        self.timeout = timeout

    def download(self, destination: str | Path) -> Path:
        destination = Path(destination)
        try:
            with urlopen(self.url, timeout=self.timeout) as response:  # noqa: S310 - configured URL
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(response.read())
        except (HTTPError, URLError, OSError) as error:
            raise CapecDataError(f"Could not download CAPEC XML from {self.url}") from error
        return destination

    def load(self, path: str | Path) -> CapecDataset:
        return CapecDataset.from_xml(path)


def _attack_patterns(root: ElementTree.Element) -> list[ElementTree.Element]:
    return [element for element in root.iter() if _local_name(element.tag) == "Attack_Pattern"]


def _parse_pattern(element: ElementTree.Element) -> CapecAttackPattern:
    capec_id = element.attrib.get("ID") or element.attrib.get("id")
    name = element.attrib.get("Name") or element.attrib.get("name")
    if not capec_id or not name:
        raise CapecDataError("CAPEC Attack_Pattern is missing ID or Name")
    description = _child_text(element, "Description")
    weaknesses = []
    for child in element.iter():
        if _local_name(child.tag) != "Related_Weakness":
            continue
        cwe_id = child.attrib.get("CWE_ID") or child.attrib.get("cwe_id")
        if cwe_id:
            weaknesses.append(_normalize_cwe(cwe_id))
    taxonomy_mappings = _parse_taxonomy_mappings(element)
    parent_capec_ids, child_capec_ids = _parse_relationships(element)
    return CapecAttackPattern(
        capec_id=_normalize_capec(capec_id),
        name=name,
        status=_attribute(element, "Status") or "Active",
        description=description,
        related_weaknesses=tuple(dict.fromkeys(weaknesses)),
        taxonomy_mappings=taxonomy_mappings,
        parent_capec_ids=parent_capec_ids,
        child_capec_ids=child_capec_ids,
        prerequisites=_parse_text_list(element, "Prerequisites", "Prerequisite"),
        execution_flow=_parse_execution_flow(element),
    )


def _child_text(element: ElementTree.Element, child_name: str) -> str:
    for child in element:
        if _local_name(child.tag) == child_name:
            return " ".join("".join(child.itertext()).split())
    return ""


def _parse_taxonomy_mappings(
    element: ElementTree.Element,
) -> tuple[CapecTaxonomyMapping, ...]:
    mappings: list[CapecTaxonomyMapping] = []
    for mapping in element.iter():
        if _local_name(mapping.tag) != "Taxonomy_Mapping":
            continue
        taxonomy_name = _attribute(mapping, "Taxonomy_Name")
        if not taxonomy_name:
            continue
        entry_id = _child_text(mapping, "Entry_ID")
        if _is_attack_taxonomy(taxonomy_name):
            entry_id = _normalize_attack_id(entry_id)
        candidate = CapecTaxonomyMapping(
            taxonomy_name=taxonomy_name,
            entry_id=entry_id,
            entry_name=_child_text(mapping, "Entry_Name"),
        )
        if candidate not in mappings:
            mappings.append(candidate)
    return tuple(mappings)


def _parse_relationships(element: ElementTree.Element) -> tuple[tuple[str, ...], tuple[str, ...]]:
    parents: list[str] = []
    children: list[str] = []
    for related in element.iter():
        if _local_name(related.tag) != "Related_Attack_Pattern":
            continue
        capec_id = _attribute(related, "CAPEC_ID")
        nature = _attribute(related, "Nature").lower()
        if not capec_id:
            continue
        normalized = _normalize_capec(capec_id)
        if nature == "childof" and normalized not in parents:
            parents.append(normalized)
        elif nature == "parentof" and normalized not in children:
            children.append(normalized)
    return tuple(parents), tuple(children)


def _parse_text_list(
    element: ElementTree.Element,
    container_name: str,
    item_name: str,
) -> tuple[str, ...]:
    for container in element:
        if _local_name(container.tag) != container_name:
            continue
        values = [
            " ".join("".join(item.itertext()).split())
            for item in container
            if _local_name(item.tag) == item_name and "".join(item.itertext()).strip()
        ]
        return tuple(dict.fromkeys(values))
    return ()


def _parse_execution_flow(element: ElementTree.Element) -> tuple[CapecExecutionStep, ...]:
    flow = next(
        (child for child in element if _local_name(child.tag) == "Execution_Flow"),
        None,
    )
    if flow is None:
        return ()
    steps: list[CapecExecutionStep] = []
    for attack_step in flow:
        if _local_name(attack_step.tag) != "Attack_Step":
            continue
        steps.append(
            CapecExecutionStep(
                step=_child_text(attack_step, "Step"),
                phase=_child_text(attack_step, "Phase"),
                description=_child_text(attack_step, "Description"),
                techniques=_parse_text_list_from_parent(attack_step, "Technique"),
            )
        )
    return tuple(steps)


def _parse_text_list_from_parent(
    element: ElementTree.Element,
    child_name: str,
) -> tuple[str, ...]:
    values = [
        " ".join("".join(child.itertext()).split())
        for child in element
        if _local_name(child.tag) == child_name and "".join(child.itertext()).strip()
    ]
    return tuple(dict.fromkeys(values))


def _link_relationships(
    patterns: tuple[CapecAttackPattern, ...],
    *,
    allowed_ids: set[str] | None = None,
) -> tuple[CapecAttackPattern, ...]:
    """Complete inverse parent/child edges while preserving XML order."""

    by_id = {pattern.capec_id: pattern for pattern in patterns}
    parents = {
        pattern.capec_id: [
            parent_id
            for parent_id in pattern.parent_capec_ids
            if allowed_ids is None or parent_id in allowed_ids
        ]
        for pattern in patterns
    }
    children = {
        pattern.capec_id: [
            child_id
            for child_id in pattern.child_capec_ids
            if allowed_ids is None or child_id in allowed_ids
        ]
        for pattern in patterns
    }
    for pattern in patterns:
        for parent_id in pattern.parent_capec_ids:
            if parent_id in children and pattern.capec_id not in children[parent_id]:
                children[parent_id].append(pattern.capec_id)
        for child_id in pattern.child_capec_ids:
            if child_id in parents and pattern.capec_id not in parents[child_id]:
                parents[child_id].append(pattern.capec_id)
    return tuple(
        pattern.model_copy(
            update={
                "parent_capec_ids": tuple(parents[pattern.capec_id]),
                "child_capec_ids": tuple(children[pattern.capec_id]),
            }
        )
        for pattern in patterns
        if pattern.capec_id in by_id
    )


def _attribute(element: ElementTree.Element, name: str) -> str:
    return next(
        (value.strip() for key, value in element.attrib.items() if key.lower() == name.lower()),
        "",
    )


def _normalize_capec(capec_id: str) -> str:
    value = capec_id.strip().upper()
    return value if value.startswith("CAPEC-") else f"CAPEC-{value}"


def _is_attack_taxonomy(name: str) -> bool:
    normalized = "".join(character for character in name.upper() if character.isalnum())
    return normalized in {"ATTACK", "MITREATTACK"}


def _normalize_attack_id(attack_id: str) -> str:
    value = attack_id.strip().upper()
    if not value:
        return ""
    return value if value.startswith("T") else f"T{value}"


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _normalize_cwe(cwe_id: str) -> str:
    value = cwe_id.strip().upper()
    return value if value.startswith("CWE-") else f"CWE-{value}"

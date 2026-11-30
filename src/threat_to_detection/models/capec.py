"""Normalized CAPEC attack-pattern models."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict


class CapecTaxonomyMapping(BaseModel):
    """One taxonomy mapping published in the CAPEC XML record."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    taxonomy_name: str
    entry_id: str = ""
    entry_name: str = ""


class CapecExecutionStep(BaseModel):
    """One structured step from a CAPEC execution flow."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    step: str
    phase: str = ""
    description: str = ""
    techniques: tuple[str, ...] = ()


class CapecAttackPattern(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    capec_id: str
    name: str
    status: str = "Active"
    description: str = ""
    related_weaknesses: tuple[str, ...] = ()
    taxonomy_mappings: tuple[CapecTaxonomyMapping, ...] = ()
    parent_capec_ids: tuple[str, ...] = ()
    child_capec_ids: tuple[str, ...] = ()
    prerequisites: tuple[str, ...] = ()
    execution_flow: tuple[CapecExecutionStep, ...] = ()

    @property
    def is_deprecated(self) -> bool:
        """Whether CAPEC marks this pattern as deprecated."""

        return self.status.casefold() == "deprecated" or self.name.upper().startswith(
            "DEPRECATED:"
        )

    @property
    def attack_ids(self) -> tuple[str, ...]:
        """Return ATT&CK IDs from CAPEC's official taxonomy mappings."""

        return tuple(
            dict.fromkeys(
                mapping.entry_id
                for mapping in self.taxonomy_mappings
                if _is_attack_taxonomy(mapping.taxonomy_name) and mapping.entry_id
            )
        )


CapecMappingStatus = Literal["direct", "inherited", "unresolved"]


def _is_attack_taxonomy(name: str) -> bool:
    normalized = "".join(character for character in name.upper() if character.isalnum())
    return normalized in {"ATTACK", "MITREATTACK"}

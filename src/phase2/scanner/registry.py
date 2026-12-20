"""Load validated passive-check definitions from the bundled YAML directory."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import List, Optional, Union

import yaml
from pydantic import ValidationError

from src.phase2.models.test_definition import TestDefinition

logger = logging.getLogger(__name__)
DEFAULT_DEFINITION_DIRECTORY = Path(__file__).with_name("test_definitions")
_TEST_REGISTRY: List[TestDefinition] = []


def load_test_registry(
    directory: Optional[Union[str, Path]] = None,
) -> List[TestDefinition]:
    """Load YAML definitions, logging and skipping invalid entries."""
    global _TEST_REGISTRY
    definition_directory = (
        Path(directory) if directory else DEFAULT_DEFINITION_DIRECTORY
    )
    if not definition_directory.is_dir():
        logger.error(
            "Test definition directory does not exist: %s",
            definition_directory,
        )
        _TEST_REGISTRY = []
        return []

    definitions: List[TestDefinition] = []
    seen_ids = set()
    paths = sorted(
        list(definition_directory.rglob("*.yaml"))
        + list(definition_directory.rglob("*.yml"))
    )
    for path in paths:
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
            definition = TestDefinition.model_validate(raw)
            if definition.id in seen_ids:
                logger.error(
                    "Duplicate test definition id '%s' in %s",
                    definition.id,
                    path,
                )
                continue
            seen_ids.add(definition.id)
            definitions.append(definition)
        except (
            OSError,
            yaml.YAMLError,
            ValidationError,
            TypeError,
            ValueError,
        ):
            logger.exception("Failed to load passive test definition %s", path)

    _TEST_REGISTRY = definitions
    return list(definitions)


def get_registry() -> List[TestDefinition]:
    return list(_TEST_REGISTRY)


def reload_registry() -> List[TestDefinition]:
    """Reload definitions from the bundled YAML directory."""
    return load_test_registry()

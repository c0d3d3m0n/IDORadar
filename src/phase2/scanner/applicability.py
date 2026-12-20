"""Generic applicability matching for passive scan definitions."""

from __future__ import annotations

from src.phase1.models.request import AuthType, IDORequest
from src.phase2.models.test_definition import ApplicabilityRule, TestDefinition


def is_applicable(rule: ApplicabilityRule, request: IDORequest) -> bool:
    auth_type = (
        request.auth.type.value if request.auth else AuthType.NONE.value
    )

    if rule.auth_type and auth_type != rule.auth_type:
        return False
    if rule.auth_type_in and auth_type not in rule.auth_type_in:
        return False
    if (
        rule.has_body is not None
        and (request.body is not None) != rule.has_body
    ):
        return False
    if (
        rule.has_resource_ids is not None
        and bool(request.resource_ids) != rule.has_resource_ids
    ):
        return False
    if rule.has_baseline_response is not None:
        has_baseline = bool(
            request.metadata.get("baseline_response")
            or request.metadata.get("baseline_response_data")
        )
        if has_baseline != rule.has_baseline_response:
            return False
    if rule.jwt_claim_present:
        payload = (request.auth.decoded_jwt or {}).get("payload", {})
        if (
            not isinstance(payload, dict)
            or rule.jwt_claim_present not in payload
        ):
            return False
    if rule.method_in and request.method.value not in rule.method_in:
        return False
    return True


def get_applicable_tests(
    request: IDORequest, registry: list[TestDefinition]
) -> list[TestDefinition]:
    return [
        definition
        for definition in registry
        if definition.enabled
        and is_applicable(definition.applies_when, request)
    ]

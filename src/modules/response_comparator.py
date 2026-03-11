"""
Response Comparison Module

Compares HTTP responses from original and modified requests
to determine if unauthorized access has occurred.
"""

import json
import re
from dataclasses import dataclass
from difflib import SequenceMatcher
from typing import Optional


@dataclass
class ComparisonResult:
    """Result of comparing an original and modified response."""

    is_suspicious: bool
    confidence_score: int  # 0–100
    status_match: bool
    body_similarity: float  # 0.0–1.0
    data_leaked: bool
    reasons: list[str]


class ResponseComparator:
    """Compares original vs. manipulated API responses."""

    # Status codes that indicate successful access
    _SUCCESS_CODES = {200, 201, 202, 203, 204}
    # Status codes that indicate proper access denial
    _DENIAL_CODES = {401, 403, 404, 405}

    def compare(
        self,
        original_status: Optional[int],
        modified_status: Optional[int],
        original_body: Optional[str],
        modified_body: Optional[str],
        original_headers: Optional[dict] = None,
        modified_headers: Optional[dict] = None,
    ) -> ComparisonResult:
        """
        Compare the original response with the modified (manipulated) response.
        Determines if the modified response indicates unauthorized access.
        """
        reasons: list[str] = []
        confidence = 0

        # ── 1. Status code analysis ───────────────────────────────────
        status_match = original_status == modified_status

        if modified_status in self._SUCCESS_CODES:
            if original_status in self._SUCCESS_CODES:
                # Both succeeded – strong indicator of access control bypass
                reasons.append(
                    f"Modified request returned success ({modified_status}), "
                    f"same as original ({original_status})"
                )
                confidence += 40
            else:
                # Modified succeeded but original didn't – unusual
                reasons.append(
                    f"Modified request succeeded ({modified_status}), "
                    f"but original did not ({original_status})"
                )
                confidence += 25
        elif modified_status in self._DENIAL_CODES:
            # Access was properly denied
            reasons.append(
                f"Server properly denied access ({modified_status})"
            )
            confidence = max(confidence - 30, 0)

        # ── 2. Body similarity analysis ───────────────────────────────
        body_similarity = 0.0
        data_leaked = False

        if original_body and modified_body:
            body_similarity = self._compute_similarity(
                original_body, modified_body
            )

            if body_similarity > 0.8 and modified_status in self._SUCCESS_CODES:
                reasons.append(
                    f"Response body highly similar ({body_similarity:.0%}) – "
                    f"data likely accessible"
                )
                confidence += 30
                data_leaked = True
            elif body_similarity > 0.5 and modified_status in self._SUCCESS_CODES:
                reasons.append(
                    f"Response body moderately similar ({body_similarity:.0%})"
                )
                confidence += 15
                data_leaked = True

            # Check for sensitive data fields in modified response
            sensitive_fields_found = self._check_sensitive_fields(modified_body)
            if sensitive_fields_found and modified_status in self._SUCCESS_CODES:
                reasons.append(
                    f"Sensitive fields found in response: "
                    f"{', '.join(sensitive_fields_found)}"
                )
                confidence += 20
                data_leaked = True

        elif modified_body and not original_body:
            # Modified request got a body when original didn't
            if modified_status in self._SUCCESS_CODES:
                reasons.append("Modified request received response body that original did not")
                confidence += 20
                data_leaked = True

        # ── 3. Content-type check ─────────────────────────────────────
        if modified_headers:
            content_type = ""
            for k, v in modified_headers.items():
                if k.lower() == "content-type":
                    content_type = v.lower()
                    break
            if "json" in content_type and modified_status in self._SUCCESS_CODES:
                if modified_body and len(modified_body) > 10:
                    reasons.append("JSON data returned in modified response")
                    confidence += 5

        # ── 4. Error message analysis ─────────────────────────────────
        if modified_body and modified_status in self._DENIAL_CODES:
            if self._has_generic_error(modified_body):
                reasons.append("Generic error response – access properly denied")
                confidence = max(confidence - 10, 0)

        # Final determination
        is_suspicious = confidence >= 40
        confidence = min(confidence, 100)

        return ComparisonResult(
            is_suspicious=is_suspicious,
            confidence_score=confidence,
            status_match=status_match,
            body_similarity=body_similarity,
            data_leaked=data_leaked,
            reasons=reasons,
        )

    def compare_cross_user(
        self,
        user_a_body: Optional[str],
        user_b_body: Optional[str],
        cross_status: Optional[int],
    ) -> ComparisonResult:
        """
        Compare User A's data with what User B received when accessing
        User A's resources. High similarity + success = IDOR/horizontal escalation.
        """
        reasons = []
        confidence = 0

        if cross_status not in self._SUCCESS_CODES:
            return ComparisonResult(
                is_suspicious=False,
                confidence_score=0,
                status_match=False,
                body_similarity=0.0,
                data_leaked=False,
                reasons=[f"Request denied with status {cross_status}"],
            )

        if not user_a_body or not user_b_body:
            return ComparisonResult(
                is_suspicious=cross_status in self._SUCCESS_CODES,
                confidence_score=30 if cross_status in self._SUCCESS_CODES else 0,
                status_match=True,
                body_similarity=0.0,
                data_leaked=False,
                reasons=["Insufficient response data for comparison"],
            )

        similarity = self._compute_similarity(user_a_body, user_b_body)

        if similarity > 0.9:
            reasons.append(f"Cross-user data nearly identical ({similarity:.0%})")
            confidence = 90
        elif similarity > 0.7:
            reasons.append(f"Cross-user data highly similar ({similarity:.0%})")
            confidence = 70
        elif similarity > 0.4:
            reasons.append(f"Cross-user data partially similar ({similarity:.0%})")
            confidence = 50
        else:
            reasons.append(f"Cross-user data dissimilar ({similarity:.0%})")
            confidence = 20

        # Check if User A's unique identifiers appear in User B's response
        leaked_ids = self._find_leaked_identifiers(user_a_body, user_b_body)
        if leaked_ids:
            reasons.append(f"User A identifiers found in User B response: {leaked_ids}")
            confidence = min(confidence + 20, 100)

        return ComparisonResult(
            is_suspicious=confidence >= 50,
            confidence_score=confidence,
            status_match=True,
            body_similarity=similarity,
            data_leaked=confidence >= 50,
            reasons=reasons,
        )

    # ── Private helpers ────────────────────────────────────────────────

    @staticmethod
    def _compute_similarity(text_a: str, text_b: str) -> float:
        """Compute similarity ratio between two strings."""
        if not text_a or not text_b:
            return 0.0
        # For large bodies, compare a trimmed version for efficiency
        max_len = 10000
        a = text_a[:max_len]
        b = text_b[:max_len]
        return SequenceMatcher(None, a, b).ratio()

    @staticmethod
    def _check_sensitive_fields(body: str) -> list[str]:
        """Look for sensitive field names in a JSON response body."""
        sensitive_keywords = [
            "email", "phone", "address", "ssn", "password",
            "credit_card", "card_number", "bank_account",
            "social_security", "date_of_birth", "dob",
            "salary", "balance", "secret",
        ]
        found = []
        body_lower = body.lower()
        for kw in sensitive_keywords:
            if kw in body_lower:
                found.append(kw)
        return found

    @staticmethod
    def _has_generic_error(body: str) -> bool:
        """Check if the response body looks like a generic error."""
        error_patterns = [
            "unauthorized", "forbidden", "access denied",
            "not allowed", "permission denied", "login required",
            "authentication required", "invalid token",
        ]
        body_lower = body.lower()
        return any(p in body_lower for p in error_patterns)

    @staticmethod
    def _find_leaked_identifiers(
        source_body: str, target_body: str
    ) -> list[str]:
        """
        Find identifiers (emails, IDs) from source that appear in target.
        """
        leaked = []
        try:
            source_data = json.loads(source_body)
            if isinstance(source_data, dict):
                # Look for identifying fields
                for key in ("id", "email", "username", "user_id", "account_id"):
                    val = source_data.get(key)
                    if val and str(val) in target_body:
                        leaked.append(f"{key}={val}")
        except (json.JSONDecodeError, TypeError):
            pass
        return leaked

"""
Request Manipulation Engine

Generates modified API requests for authorization testing.
Supports parameter mutation, token swapping, and role-based request generation.
"""

import copy
import re
from dataclasses import dataclass
from typing import Optional

from src.models.models import CapturedRequest, AuthConfig


@dataclass
class ManipulatedRequest:
    """A request that has been modified for testing."""

    original_request_id: int
    method: str
    url: str
    headers: dict
    body: Optional[str]

    # Metadata about what was changed
    manipulation_type: str  # "token_swap", "id_replace", "param_modify"
    source_role: str  # Original role
    target_role: str  # Role whose token is being used
    modified_params: list[str]  # Which parameters were changed


class RequestManipulationEngine:
    """Generates modified requests for authorization testing."""

    # Regex patterns to find numeric IDs in URL paths
    _ID_PATTERN = re.compile(r"/(\d+)(?=/|$)")
    # UUID pattern
    _UUID_PATTERN = re.compile(
        r"/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?=/|$)",
        re.IGNORECASE,
    )

    def generate_token_swap_requests(
        self,
        request: CapturedRequest,
        auth_configs: list[AuthConfig],
        source_role: str,
    ) -> list[ManipulatedRequest]:
        """
        For each auth config, create a request that uses that role's token
        instead of the original token.
        """
        results: list[ManipulatedRequest] = []

        for config in auth_configs:
            if config.role_name == source_role:
                continue  # Skip the original role
            if not config.is_active:
                continue

            new_headers = self._swap_auth_token(
                original_headers=request.request_headers or {},
                auth_config=config,
            )

            results.append(
                ManipulatedRequest(
                    original_request_id=request.id,
                    method=request.method,
                    url=request.url,
                    headers=new_headers,
                    body=request.request_body,
                    manipulation_type="token_swap",
                    source_role=source_role,
                    target_role=config.role_name,
                    modified_params=["authorization_token"],
                )
            )

        return results

    def generate_idor_requests(
        self,
        request: CapturedRequest,
        id_replacements: Optional[list[str]] = None,
    ) -> list[ManipulatedRequest]:
        """
        Generate requests with modified resource IDs for IDOR testing.
        Replaces numeric IDs and UUIDs in the URL path.
        """
        results: list[ManipulatedRequest] = []
        url = request.url

        # Find all numeric IDs in the path
        numeric_ids = self._ID_PATTERN.findall(url)
        uuid_ids = self._UUID_PATTERN.findall(url)

        if not numeric_ids and not uuid_ids:
            return results

        # Generate replacement IDs
        for original_id in numeric_ids:
            replacement_ids = id_replacements or self._generate_numeric_replacements(
                original_id
            )
            for new_id in replacement_ids:
                new_url = url.replace(f"/{original_id}", f"/{new_id}", 1)
                results.append(
                    ManipulatedRequest(
                        original_request_id=request.id,
                        method=request.method,
                        url=new_url,
                        headers=dict(request.request_headers or {}),
                        body=request.request_body,
                        manipulation_type="id_replace",
                        source_role="original",
                        target_role="original",
                        modified_params=[f"path_id:{original_id}->{new_id}"],
                    )
                )

        return results

    def generate_combined_requests(
        self,
        request: CapturedRequest,
        auth_configs: list[AuthConfig],
        source_role: str,
    ) -> list[ManipulatedRequest]:
        """
        Combine token swapping + IDOR manipulation.
        For each role, swap the token AND try different resource IDs.
        """
        results: list[ManipulatedRequest] = []

        # Get token-swapped requests first
        swapped = self.generate_token_swap_requests(
            request, auth_configs, source_role
        )
        results.extend(swapped)

        # Get IDOR requests with original auth
        idor_requests = self.generate_idor_requests(request)
        results.extend(idor_requests)

        # Combined: swap token + change ID
        for config in auth_configs:
            if config.role_name == source_role or not config.is_active:
                continue

            url = request.url
            numeric_ids = self._ID_PATTERN.findall(url)
            for original_id in numeric_ids:
                replacements = self._generate_numeric_replacements(original_id)
                for new_id in replacements:
                    new_url = url.replace(f"/{original_id}", f"/{new_id}", 1)
                    new_headers = self._swap_auth_token(
                        original_headers=request.request_headers or {},
                        auth_config=config,
                    )
                    results.append(
                        ManipulatedRequest(
                            original_request_id=request.id,
                            method=request.method,
                            url=new_url,
                            headers=new_headers,
                            body=request.request_body,
                            manipulation_type="combined",
                            source_role=source_role,
                            target_role=config.role_name,
                            modified_params=[
                                "authorization_token",
                                f"path_id:{original_id}->{new_id}",
                            ],
                        )
                    )

        return results

    def generate_remove_auth_requests(
        self,
        request: CapturedRequest,
    ) -> list[ManipulatedRequest]:
        """Generate requests with authentication removed entirely."""
        headers = dict(request.request_headers or {})
        removed = []

        # Remove Authorization header
        for key in list(headers.keys()):
            if key.lower() in ("authorization", "x-api-key", "x-auth-token", "x-access-token"):
                removed.append(key)
                del headers[key]

        if not removed:
            return []

        return [
            ManipulatedRequest(
                original_request_id=request.id,
                method=request.method,
                url=request.url,
                headers=headers,
                body=request.request_body,
                manipulation_type="remove_auth",
                source_role="original",
                target_role="unauthenticated",
                modified_params=[f"removed:{','.join(removed)}"],
            )
        ]

    # ── Private helpers ────────────────────────────────────────────────

    @staticmethod
    def _swap_auth_token(
        original_headers: dict, auth_config: AuthConfig
    ) -> dict:
        """Replace the auth token in headers with the target role's token."""
        headers = dict(original_headers)

        if auth_config.auth_type.value in ("jwt", "oauth"):
            headers["Authorization"] = f"Bearer {auth_config.token_value}"
            # Remove old auth headers with different casing
            for key in list(headers.keys()):
                if key.lower() == "authorization" and key != "Authorization":
                    del headers[key]

        elif auth_config.auth_type.value == "api_key":
            # Replace common API key headers
            for key in list(headers.keys()):
                if key.lower() in ("x-api-key", "api-key", "apikey"):
                    headers[key] = auth_config.token_value
                    break
            else:
                headers["X-API-Key"] = auth_config.token_value

        elif auth_config.auth_type.value == "session_cookie":
            headers["Cookie"] = f"session={auth_config.token_value}"

        elif auth_config.auth_type.value == "basic":
            headers["Authorization"] = f"Basic {auth_config.token_value}"

        # Merge any extra headers from auth config
        if auth_config.headers:
            headers.update(auth_config.headers)

        return headers

    @staticmethod
    def _generate_numeric_replacements(original_id: str) -> list[str]:
        """Generate nearby numeric IDs for IDOR testing."""
        try:
            num = int(original_id)
        except ValueError:
            return []

        candidates = set()
        # Adjacent IDs
        candidates.add(str(num + 1))
        candidates.add(str(num - 1))
        # Nearby IDs
        candidates.add(str(num + 10))
        candidates.add(str(num + 100))
        # Boundary values
        candidates.add("0")
        candidates.add("1")

        candidates.discard(original_id)
        candidates.discard(str(num))  # Remove if duplicated
        return sorted(candidates)

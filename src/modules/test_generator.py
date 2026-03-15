"""
Test Generator — Generate test cases from OpenAPI specification endpoints.
"""

import json
import logging
from typing import Any, Dict, List, Optional

from src.modules.swagger_parser import SwaggerParser

logger = logging.getLogger(__name__)


class TestCase:
    """Represents a single test case."""

    def __init__(
        self,
        name: str,
        endpoint: str,
        method: str,
        description: str = "",
        test_type: str = "standard",
    ):
        """
        Initialize test case.

        Args:
            name: Test case name
            endpoint: API endpoint path
            method: HTTP method
            description: Test description
            test_type: Type of test (standard, auth, idor, privilege_escalation, etc.)
        """
        self.name = name
        self.endpoint = endpoint
        self.method = method
        self.description = description
        self.test_type = test_type
        self.headers: Dict[str, str] = {}
        self.parameters: Dict[str, Any] = {}
        self.body: Optional[Dict[str, Any]] = None
        self.expected_status: Optional[int] = None
        self.expected_response: Optional[Dict[str, Any]] = None
        self.auth_required: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """Convert test case to dictionary."""
        return {
            "name": self.name,
            "endpoint": self.endpoint,
            "method": self.method,
            "description": self.description,
            "test_type": self.test_type,
            "headers": self.headers,
            "parameters": self.parameters,
            "body": self.body,
            "expected_status": self.expected_status,
            "expected_response": self.expected_response,
            "auth_required": self.auth_required,
        }


class TestGenerator:
    """Generate test cases from OpenAPI specifications."""

    def __init__(self, parser: SwaggerParser):
        """
        Initialize test generator.

        Args:
            parser: SwaggerParser instance with parsed specification
        """
        self.parser = parser
        self.test_cases: List[TestCase] = []
        self.auth_schemes = parser.extract_auth_schemes()
        self.endpoints = parser.extract_endpoints()

    def generate_test_suite(self) -> List[TestCase]:
        """
        Generate comprehensive test suite for all endpoints.

        Returns:
            List of generated test cases
        """
        self.test_cases = []

        for endpoint in self.endpoints:
            # Skip deprecated endpoints
            if endpoint.get("deprecated"):
                logger.info(f"Skipping deprecated endpoint: {endpoint['path']}")
                continue

            # Generate standard tests
            self._generate_standard_tests(endpoint)

            # Generate authentication tests
            if endpoint.get("security"):
                self._generate_auth_tests(endpoint)

            # Generate parameter tests
            self._generate_parameter_tests(endpoint)

            # Generate IDOR tests for ID-based endpoints
            if self._is_id_based_endpoint(endpoint):
                self._generate_idor_tests(endpoint)

        logger.info(f"Generated {len(self.test_cases)} test cases")
        return self.test_cases

    def _generate_standard_tests(self, endpoint: Dict[str, Any]) -> None:
        """
        Generate standard happy-path tests.

        Args:
            endpoint: Endpoint definition
        """
        path = endpoint["path"]
        method = endpoint["method"]

        # Valid request test
        test = TestCase(
            name=f"{method}_{path.replace('/', '_')}_valid",
            endpoint=path,
            method=method,
            description=f"Valid {method} request to {path}",
            test_type="standard",
        )

        # Extract expected status codes (use first successful one)
        responses = endpoint.get("responses", {})
        for status_code_str, response in responses.items():
            status_code = int(status_code_str.split()[0]) if status_code_str.isdigit() or status_code_str[
                0
            ].isdigit() else 200
            if 200 <= status_code < 300:
                test.expected_status = status_code
                break

        test.expected_status = test.expected_status or 200
        self.test_cases.append(test)

        logger.info(f"Generated standard test: {test.name}")

    def _generate_auth_tests(self, endpoint: Dict[str, Any]) -> None:
        """
        Generate authentication-related tests.

        Args:
            endpoint: Endpoint definition
        """
        path = endpoint["path"]
        method = endpoint["method"]
        security = endpoint.get("security", [])

        if not security:
            return

        # Test without authentication
        test = TestCase(
            name=f"{method}_{path.replace('/', '_')}_no_auth",
            endpoint=path,
            method=method,
            description=f"Request without authentication",
            test_type="auth",
        )
        test.expected_status = 401
        test.auth_required = False
        self.test_cases.append(test)

        # Test with invalid token
        test = TestCase(
            name=f"{method}_{path.replace('/', '_')}_invalid_auth",
            endpoint=path,
            method=method,
            description=f"Request with invalid/expired token",
            test_type="auth",
        )
        test.headers["Authorization"] = "Bearer invalid_token_12345"
        test.expected_status = 401
        test.auth_required = True
        self.test_cases.append(test)

        logger.info(f"Generated auth tests for: {path}")

    def _generate_parameter_tests(self, endpoint: Dict[str, Any]) -> None:
        """
        Generate parameter validation tests.

        Args:
            endpoint: Endpoint definition
        """
        path = endpoint["path"]
        method = endpoint["method"]
        parameters = endpoint.get("parameters", [])

        if not parameters:
            return

        # Test with missing required parameters
        required_params = [p for p in parameters if p.get("required", False)]
        if required_params:
            test = TestCase(
                name=f"{method}_{path.replace('/', '_')}_missing_required",
                endpoint=path,
                method=method,
                description=f"Request with missing required parameters",
                test_type="parameter",
            )
            test.expected_status = 400
            self.test_cases.append(test)

        # Test with invalid parameter types
        for param in parameters[:2]:  # Limit to first 2 to avoid explosion
            if param.get("schema", {}).get("type") in ["integer", "number"]:
                test = TestCase(
                    name=f"{method}_{path.replace('/', '_')}_invalid_{param['name']}",
                    endpoint=path,
                    method=method,
                    description=f"Request with invalid {param['name']} parameter type",
                    test_type="parameter",
                )
                test.parameters[param["name"]] = "invalid_string_for_number"
                test.expected_status = 400
                self.test_cases.append(test)

        logger.info(f"Generated parameter tests for: {path}")

    def _generate_idor_tests(self, endpoint: Dict[str, Any]) -> None:
        """
        Generate IDOR (Insecure Direct Object Reference) tests.

        Args:
            endpoint: Endpoint definition
        """
        path = endpoint["path"]
        method = endpoint["method"]

        # Test accessing different resource IDs
        test = TestCase(
            name=f"{method}_{path.replace('/', '_')}_idor_different_id",
            endpoint=path,
            method=method,
            description=f"Attempt to access another user's resource (IDOR)",
            test_type="idor",
        )

        # Replace ID with placeholder
        test.endpoint = path.replace("{id}", "{{OTHER_USER_ID}}")
        test.expected_status = 403  # Should be forbidden or not found
        test.auth_required = True

        self.test_cases.append(test)

        logger.info(f"Generated IDOR tests for: {path}")

    def _generate_privilege_escalation_tests(
        self, endpoint: Dict[str, Any], auth_scheme_name: str
    ) -> None:
        """
        Generate privilege escalation tests.

        Args:
            endpoint: Endpoint definition
            auth_scheme_name: Name of authentication scheme
        """
        path = endpoint["path"]
        method = endpoint["method"]

        # Test regular user accessing admin endpoint
        test = TestCase(
            name=f"{method}_{path.replace('/', '_')}_privilege_escalation",
            endpoint=path,
            method=method,
            description=f"Regular user attempting to access admin resource",
            test_type="privilege_escalation",
        )

        test.headers["Authorization"] = "Bearer {{USER_TOKEN}}"
        test.expected_status = 403
        test.auth_required = True

        self.test_cases.append(test)

        logger.info(f"Generated privilege escalation tests for: {path}")

    def _is_id_based_endpoint(self, endpoint: Dict[str, Any]) -> bool:
        """
        Check if endpoint contains ID parameter (suitable for IDOR testing).

        Args:
            endpoint: Endpoint definition

        Returns:
            True if endpoint appears to be ID-based
        """
        path = endpoint["path"]
        parameters = endpoint.get("parameters", [])

        # Check path for ID pattern
        if "{id}" in path or "{ID}" in path or "{userId}" in path:
            return True

        # Check parameters
        for param in parameters:
            if "id" in param.get("name", "").lower():
                return True

        return False

    def generate_tests_for_endpoint(
        self, endpoint_path: str, method: str = "GET"
    ) -> List[TestCase]:
        """
        Generate tests for a specific endpoint.

        Args:
            endpoint_path: Path of endpoint
            method: HTTP method

        Returns:
            List of generated test cases
        """
        endpoint = next(
            (ep for ep in self.endpoints if ep["path"] == endpoint_path and ep["method"] == method),
            None,
        )

        if not endpoint:
            logger.warning(f"Endpoint not found: {method} {endpoint_path}")
            return []

        tests = []
        self._generate_standard_tests(endpoint)
        self._generate_auth_tests(endpoint)
        self._generate_parameter_tests(endpoint)

        return tests

    def get_test_cases_by_tag(self, tag: str) -> List[TestCase]:
        """
        Get test cases for a specific tag.

        Args:
            tag: Tag to filter by

        Returns:
            List of test cases
        """
        if not self.test_cases:
            self.generate_test_suite()

        endpoints_with_tag = [ep for ep in self.endpoints if tag in ep.get("tags", [])]
        return [tc for tc in self.test_cases if any(tc.endpoint == ep["path"] for ep in endpoints_with_tag)]

    def get_test_cases_by_type(self, test_type: str) -> List[TestCase]:
        """
        Get test cases by type.

        Args:
            test_type: Type of test (standard, auth, idor, etc.)

        Returns:
            List of test cases
        """
        if not self.test_cases:
            self.generate_test_suite()

        return [tc for tc in self.test_cases if tc.test_type == test_type]

    def export_test_suite(self, format: str = "json") -> str:
        """
        Export test suite as JSON or other format.

        Args:
            format: Export format (json, yaml, etc.)

        Returns:
            Exported test suite as string
        """
        if not self.test_cases:
            self.generate_test_suite()

        test_dicts = [tc.to_dict() for tc in self.test_cases]

        if format == "json":
            return json.dumps(test_dicts, indent=2)

        logger.warning(f"Format {format} not implemented, using JSON")
        return json.dumps(test_dicts, indent=2)

    def get_test_statistics(self) -> Dict[str, Any]:
        """
        Get statistics about generated test cases.

        Returns:
            Dictionary of statistics
        """
        if not self.test_cases:
            self.generate_test_suite()

        stats = {
            "total_tests": len(self.test_cases),
            "by_type": {},
            "by_method": {},
            "by_endpoint": {},
        }

        for test in self.test_cases:
            # By type
            stats["by_type"][test.test_type] = stats["by_type"].get(test.test_type, 0) + 1

            # By method
            stats["by_method"][test.method] = stats["by_method"].get(test.method, 0) + 1

            # By endpoint
            stats["by_endpoint"][test.endpoint] = stats["by_endpoint"].get(test.endpoint, 0) + 1

        return stats

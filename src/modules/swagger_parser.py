"""
Swagger/OpenAPI Parser — Extract & validate API endpoints from OpenAPI specifications.
"""

import json
import logging
from typing import Any, Dict, List, Optional

import yaml
from jsonschema import Draft7Validator, ValidationError

logger = logging.getLogger(__name__)


class SwaggerParser:
    """Parse OpenAPI/Swagger specifications and extract endpoint information."""

    def __init__(self):
        """Initialize parser."""
        self.spec: Dict[str, Any] = {}
        self.endpoints: List[Dict[str, Any]] = []
        self.auth_schemes: Dict[str, Any] = {}

    def parse_swagger_json(self, content: str | bytes) -> Dict[str, Any]:
        """
        Parse and validate Swagger/OpenAPI JSON or YAML content.

        Args:
            content: JSON or YAML content as string or bytes

        Returns:
            Parsed specification dictionary

        Raises:
            ValueError: If parsing or validation fails
        """
        try:
            # Handle bytes
            if isinstance(content, bytes):
                content = content.decode("utf-8")

            # Try JSON first, then YAML
            try:
                self.spec = json.loads(content)
            except json.JSONDecodeError:
                self.spec = yaml.safe_load(content)

            if not self.spec:
                raise ValueError("Invalid or empty specification")

            # Validate OpenAPI structure
            self._validate_spec()

            logger.info(
                f"Successfully parsed OpenAPI spec: {self.spec.get('info', {}).get('title', 'Unknown')}"
            )
            return self.spec

        except Exception as e:
            logger.error(f"Failed to parse Swagger/OpenAPI spec: {str(e)}")
            raise ValueError(f"Invalid Swagger/OpenAPI specification: {str(e)}")

    def _validate_spec(self) -> None:
        """
        Validate OpenAPI specification structure.

        Raises:
            ValueError: If spec is invalid
        """
        required_fields = ["openapi", "info", "paths"] if "openapi" in self.spec else [
            "swagger",
            "info",
            "paths",
        ]

        for field in required_fields:
            if field not in self.spec:
                raise ValueError(f"Missing required field: {field}")

    def extract_endpoints(self) -> List[Dict[str, Any]]:
        """
        Extract all endpoints from the specification.

        Returns:
            List of endpoint dictionaries
        """
        self.endpoints = []

        if "paths" not in self.spec:
            return self.endpoints

        base_path = self.spec.get("basePath", "")
        paths = self.spec.get("paths", {})

        for path, path_item in paths.items():
            # Skip parameters object
            if path.startswith("x-"):
                continue

            full_path = f"{base_path}{path}".replace("//", "/")

            for method, operation in path_item.items():
                # Skip non-HTTP methods
                if method.startswith("x-") or method == "parameters":
                    continue

                if not isinstance(operation, dict) or "responses" not in operation:
                    continue

                endpoint = {
                    "path": full_path,
                    "method": method.upper(),
                    "operationId": operation.get("operationId", f"{method}_{path.replace('/', '_')}"),
                    "summary": operation.get("summary", ""),
                    "description": operation.get("description", ""),
                    "parameters": self._extract_parameters(operation, path_item),
                    "requestBody": operation.get("requestBody", None),
                    "responses": operation.get("responses", {}),
                    "security": operation.get("security", self.spec.get("security", [])),
                    "tags": operation.get("tags", []),
                    "deprecated": operation.get("deprecated", False),
                }

                self.endpoints.append(endpoint)

        logger.info(f"Extracted {len(self.endpoints)} endpoints from specification")
        return self.endpoints

    def _extract_parameters(
        self, operation: Dict[str, Any], path_item: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """
        Extract parameters from operation and path item.

        Args:
            operation: Operation object
            path_item: Path item object

        Returns:
            List of parameters
        """
        parameters = []

        # Path item level parameters (shared across methods)
        for param in path_item.get("parameters", []):
            if isinstance(param, dict):
                parameters.append(param)

        # Operation level parameters
        for param in operation.get("parameters", []):
            if isinstance(param, dict):
                # Check if parameter is already in list (avoid duplicates)
                param_key = (param.get("name"), param.get("in"))
                if not any(
                    p.get("name") == param.get("name") and p.get("in") == param.get("in")
                    for p in parameters
                ):
                    parameters.append(param)

        return parameters

    def extract_auth_schemes(self) -> Dict[str, Any]:
        """
        Extract security/authentication schemes from specification.

        Returns:
            Dictionary of security schemes
        """
        self.auth_schemes = {}

        # OpenAPI 3.x
        if "components" in self.spec and "securitySchemes" in self.spec["components"]:
            self.auth_schemes = self.spec["components"]["securitySchemes"]

        # Swagger 2.0
        elif "securityDefinitions" in self.spec:
            self.auth_schemes = self.spec["securityDefinitions"]

        logger.info(f"Found {len(self.auth_schemes)} security schemes")
        return self.auth_schemes

    def get_endpoint_by_operation_id(self, operation_id: str) -> Optional[Dict[str, Any]]:
        """
        Get endpoint by operation ID.

        Args:
            operation_id: Operation ID to search for

        Returns:
            Endpoint dictionary or None
        """
        if not self.endpoints:
            self.extract_endpoints()

        for endpoint in self.endpoints:
            if endpoint["operationId"] == operation_id:
                return endpoint

        return None

    def get_endpoints_by_tag(self, tag: str) -> List[Dict[str, Any]]:
        """
        Get all endpoints with a specific tag.

        Args:
            tag: Tag to filter by

        Returns:
            List of matching endpoints
        """
        if not self.endpoints:
            self.extract_endpoints()

        return [ep for ep in self.endpoints if tag in ep.get("tags", [])]

    def get_required_auth_schemes(self) -> List[str]:
        """
        Get list of required authentication schemes.

        Returns:
            List of scheme names
        """
        schemes = []

        if "security" in self.spec:
            for security_req in self.spec.get("security", []):
                schemes.extend(security_req.keys())

        return list(set(schemes))

    def get_servers(self) -> List[Dict[str, str]]:
        """
        Get server definitions from specification.

        Returns:
            List of server dictionaries with URL and description
        """
        # OpenAPI 3.x
        if "servers" in self.spec:
            return self.spec["servers"]

        # Swagger 2.0 - construct from host, basePath, schemes
        servers = []
        schemes = self.spec.get("schemes", ["https"])
        host = self.spec.get("host")
        base_path = self.spec.get("basePath", "")

        if host:
            for scheme in schemes:
                servers.append(
                    {
                        "url": f"{scheme}://{host}{base_path}",
                        "description": f"{scheme.upper()} endpoint",
                    }
                )

        return servers

    def get_summary(self) -> Dict[str, Any]:
        """
        Get summary of the API specification.

        Returns:
            Summary dictionary
        """
        return {
            "title": self.spec.get("info", {}).get("title", "Unknown"),
            "version": self.spec.get("info", {}).get("version", "Unknown"),
            "description": self.spec.get("info", {}).get("description", ""),
            "contact": self.spec.get("info", {}).get("contact", {}),
            "endpoints_count": len(self.endpoints),
            "auth_schemes": list(self.auth_schemes.keys()),
            "servers": self.get_servers(),
        }

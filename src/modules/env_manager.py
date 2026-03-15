"""
Environment Manager — Handle environment variables, secrets, and variable substitution for tests.
"""

import logging
import re
from typing import Any, Dict, Optional

from cryptography.fernet import Fernet

logger = logging.getLogger(__name__)


class EnvironmentManager:
    """Manage environment variables and secrets for test execution."""

    def __init__(self, encryption_key: Optional[str] = None):
        """
        Initialize environment manager.

        Args:
            encryption_key: Fernet encryption key for storing sensitive data
        """
        self.variables: Dict[str, str] = {}
        self.sensitive_keys: set = set()

        # Initialize encryption for sensitive data
        if encryption_key:
            self.cipher_suite = Fernet(encryption_key)
        else:
            # Generate a new key if not provided
            encryption_key = Fernet.generate_key()
            self.cipher_suite = Fernet(encryption_key)
            self.encryption_key = encryption_key.decode()

    def add_variable(
        self, key: str, value: str, is_sensitive: bool = False
    ) -> None:
        """
        Add an environment variable.

        Args:
            key: Variable name
            value: Variable value
            is_sensitive: Whether to encrypt the value
        """
        if is_sensitive:
            encrypted_value = self.cipher_suite.encrypt(value.encode()).decode()
            self.variables[key] = encrypted_value
            self.sensitive_keys.add(key)
            logger.info(f"Added sensitive variable: {key}")
        else:
            self.variables[key] = value
            logger.info(f"Added variable: {key}")

    def get_variable(self, key: str, default: Optional[str] = None) -> Optional[str]:
        """
        Get a variable value (decrypting if necessary).

        Args:
            key: Variable name
            default: Default value if not found

        Returns:
            Variable value
        """
        if key not in self.variables:
            return default

        value = self.variables[key]

        # Decrypt if sensitive
        if key in self.sensitive_keys:
            try:
                value = self.cipher_suite.decrypt(value.encode()).decode()
            except Exception as e:
                logger.error(f"Failed to decrypt sensitive variable {key}: {str(e)}")
                return default

        return value

    def update_variable(
        self, key: str, value: str, is_sensitive: bool = False
    ) -> None:
        """
        Update an existing variable.

        Args:
            key: Variable name
            value: New value
            is_sensitive: Whether to encrypt the value
        """
        self.add_variable(key, value, is_sensitive)

    def remove_variable(self, key: str) -> bool:
        """
        Remove a variable.

        Args:
            key: Variable name

        Returns:
            True if removed, False if not found
        """
        if key in self.variables:
            del self.variables[key]
            self.sensitive_keys.discard(key)
            logger.info(f"Removed variable: {key}")
            return True

        return False

    def load_variables_from_dict(
        self, variables: Dict[str, Any], sensitive_keys: Optional[list] = None
    ) -> None:
        """
        Load multiple variables from a dictionary.

        Args:
            variables: Dictionary of variables
            sensitive_keys: List of keys to treat as sensitive
        """
        sensitive_keys = sensitive_keys or []

        for key, value in variables.items():
            is_sensitive = key in sensitive_keys or any(
                sensitive in key.lower() for sensitive in ["token", "password", "key", "secret"]
            )
            self.add_variable(key, str(value), is_sensitive)

    def substitute_variables(self, text: str) -> str:
        """
        Substitute {{VARIABLE}} placeholders in text with actual values.

        Args:
            text: Text with placeholders (e.g., "Authorization: {{AUTH_TOKEN}}")

        Returns:
            Text with substituted values
        """
        # Find all {{VARIABLE}} patterns
        pattern = r"\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}"
        matches = re.findall(pattern, text)

        for var_name in matches:
            value = self.get_variable(var_name)
            if value:
                text = text.replace(f"{{{{{var_name}}}}}", value)
            else:
                logger.warning(f"Variable not found: {var_name}")

        return text

    def substitute_in_dict(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Recursively substitute variables in a dictionary.

        Args:
            data: Dictionary potentially containing placeholders

        Returns:
            Dictionary with substituted values
        """
        result = {}

        for key, value in data.items():
            if isinstance(value, str):
                result[key] = self.substitute_variables(value)
            elif isinstance(value, dict):
                result[key] = self.substitute_in_dict(value)
            elif isinstance(value, list):
                result[key] = [
                    self.substitute_variables(item) if isinstance(item, str) else item
                    for item in value
                ]
            else:
                result[key] = value

        return result

    def substitute_in_headers(
        self, headers: Dict[str, str]
    ) -> Dict[str, str]:
        """
        Substitute variables in request headers.

        Args:
            headers: Dictionary of headers

        Returns:
            Headers with substituted values
        """
        return {key: self.substitute_variables(value) for key, value in headers.items()}

    def get_all_variables(self, include_sensitive: bool = False) -> Dict[str, str]:
        """
        Get all variables.

        Args:
            include_sensitive: Whether to include sensitive values (unencrypted)

        Returns:
            Dictionary of variables
        """
        if not include_sensitive:
            return {
                key: value
                for key, value in self.variables.items()
                if key not in self.sensitive_keys
            }

        # Decrypt sensitive values
        decrypted = {}
        for key, value in self.variables.items():
            if key in self.sensitive_keys:
                decrypted[key] = self.get_variable(key)
            else:
                decrypted[key] = value

        return decrypted

    def export_variables(self, include_values: bool = False) -> Dict[str, Any]:
        """
        Export variables as a dictionary (without sensitive values).

        Args:
            include_values: Whether to include values (only non-sensitive)

        Returns:
            Exported variables dictionary
        """
        result = {}

        for key, value in self.variables.items():
            if key in self.sensitive_keys:
                result[key] = {"value": "***ENCRYPTED***", "sensitive": True}
            else:
                if include_values:
                    result[key] = {"value": value, "sensitive": False}
                else:
                    result[key] = {"sensitive": False}

        return result

    def is_variable_present(self, var_name: str) -> bool:
        """
        Check if a variable is present.

        Args:
            var_name: Variable name

        Returns:
            True if present, False otherwise
        """
        return var_name in self.variables

    def validate_required_variables(self, required: list) -> tuple[bool, list]:
        """
        Validate that all required variables are present.

        Args:
            required: List of required variable names

        Returns:
            Tuple of (is_valid, missing_variables)
        """
        missing = [var for var in required if not self.is_variable_present(var)]
        return len(missing) == 0, missing

    def get_file_content_with_substitution(self, file_path: str) -> str:
        """
        Read a file and substitute variables in its content.

        Args:
            file_path: Path to file

        Returns:
            File content with substituted values
        """
        try:
            with open(file_path, "r") as f:
                content = f.read()
            return self.substitute_variables(content)
        except Exception as e:
            logger.error(f"Failed to read file {file_path}: {str(e)}")
            raise

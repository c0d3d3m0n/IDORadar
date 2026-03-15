"""
Test Executor — Execute generated test cases and collect results.
"""

import asyncio
import json
import logging
import time
from typing import Any, Dict, List, Optional

import httpx

from src.modules.env_manager import EnvironmentManager
from src.modules.test_generator import TestCase

logger = logging.getLogger(__name__)


class TestResult:
    """Represents a single test result."""

    def __init__(self, test_case: TestCase):
        """
        Initialize test result.

        Args:
            test_case: TestCase instance
        """
        self.test_case = test_case
        self.status: str = "pending"  # pending, passed, failed, error
        self.response_status: Optional[int] = None
        self.response_body: Optional[str] = None
        self.response_headers: Optional[Dict[str, str]] = None
        self.error_message: Optional[str] = None
        self.response_time: float = 0
        self.timestamp: float = time.time()
        self.assertions_passed: int = 0
        self.assertions_failed: int = 0

    def to_dict(self) -> Dict[str, Any]:
        """Convert result to dictionary."""
        return {
            "test_name": self.test_case.name,
            "endpoint": self.test_case.endpoint,
            "method": self.test_case.method,
            "status": self.status,
            "response_status": self.response_status,
            "response_body": self.response_body,
            "response_headers": self.response_headers,
            "error_message": self.error_message,
            "response_time": self.response_time,
            "timestamp": self.timestamp,
            "assertions_passed": self.assertions_passed,
            "assertions_failed": self.assertions_failed,
        }


class TestExecutor:
    """Execute test cases against API endpoints."""

    def __init__(
        self,
        base_url: str,
        env_manager: Optional[EnvironmentManager] = None,
        timeout: float = 10.0,
        max_concurrent: int = 5,
    ):
        """
        Initialize test executor.

        Args:
            base_url: Base URL of API
            env_manager: EnvironmentManager instance for variable substitution
            timeout: Request timeout in seconds
            max_concurrent: Maximum concurrent requests
        """
        self.base_url = base_url.rstrip("/")
        self.env_manager = env_manager or EnvironmentManager()
        self.timeout = timeout
        self.max_concurrent = max_concurrent
        self.results: List[TestResult] = []
        self.semaphore = asyncio.Semaphore(max_concurrent)

    async def execute_test_suite(
        self, test_cases: List[TestCase], headers: Optional[Dict[str, str]] = None
    ) -> List[TestResult]:
        """
        Execute all test cases asynchronously.

        Args:
            test_cases: List of test cases to execute
            headers: Default headers for all requests

        Returns:
            List of test results
        """
        self.results = []
        default_headers = headers or {}

        # Add environment variables substitution to headers
        default_headers = self.env_manager.substitute_in_headers(default_headers)

        tasks = [
            self._execute_test(tc, default_headers.copy()) for tc in test_cases
        ]

        logger.info(f"Starting execution of {len(test_cases)} tests")
        results = await asyncio.gather(*tasks, return_exceptions=True)

        # Handle exceptions
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                test_result = TestResult(test_cases[i])
                test_result.status = "error"
                test_result.error_message = str(result)
                self.results.append(test_result)
            else:
                self.results.append(result)

        logger.info(
            f"Test execution completed. "
            f"Passed: {sum(1 for r in self.results if r.status == 'passed')}, "
            f"Failed: {sum(1 for r in self.results if r.status == 'failed')}, "
            f"Errors: {sum(1 for r in self.results if r.status == 'error')}"
        )

        return self.results

    async def _execute_test(
        self, test_case: TestCase, headers: Dict[str, str]
    ) -> TestResult:
        """
        Execute a single test case.

        Args:
            test_case: TestCase to execute
            headers: Headers for request

        Returns:
            TestResult instance
        """
        async with self.semaphore:
            result = TestResult(test_case)

            try:
                # Substitute variables in endpoint and headers
                endpoint = self.env_manager.substitute_variables(test_case.endpoint)
                url = f"{self.base_url}{endpoint}"

                # Update headers with test case headers
                test_headers = headers.copy()
                test_headers.update(
                    self.env_manager.substitute_in_headers(test_case.headers)
                )

                # Substitute parameters
                params = self.env_manager.substitute_in_dict(
                    test_case.parameters
                )

                # Substitute body
                body = None
                if test_case.body:
                    body = self.env_manager.substitute_in_dict(test_case.body)

                # Make request
                start_time = time.time()

                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    response = await client.request(
                        method=test_case.method,
                        url=url,
                        headers=test_headers,
                        params=params,
                        json=body if test_case.method in ["POST", "PUT", "PATCH"] else None,
                    )

                result.response_time = time.time() - start_time
                result.response_status = response.status_code
                result.response_headers = dict(response.headers)

                # Try to parse response body
                try:
                    result.response_body = response.text
                except Exception:
                    result.response_body = None

                # Validate response
                result = self._validate_response(result, test_case)

                logger.info(
                    f"✓ {test_case.name} - Status: {result.response_status}, "
                    f"Time: {result.response_time:.3f}s, Result: {result.status}"
                )

            except asyncio.TimeoutError:
                result.status = "error"
                result.error_message = f"Request timeout exceeded ({self.timeout}s)"
                logger.error(f"✗ {test_case.name} - Timeout")

            except httpx.ConnectError as e:
                result.status = "error"
                result.error_message = f"Connection error: {str(e)}"
                logger.error(f"✗ {test_case.name} - Connection error")

            except Exception as e:
                result.status = "error"
                result.error_message = str(e)
                logger.error(f"✗ {test_case.name} - Error: {str(e)}")

            return result

    def _validate_response(self, result: TestResult, test_case: TestCase) -> TestResult:
        """
        Validate response against test expectations.

        Args:
            result: TestResult to validate
            test_case: TestCase with expected values

        Returns:
            Updated TestResult
        """
        result.status = "passed"

        # Check status code
        if test_case.expected_status:
            if result.response_status == test_case.expected_status:
                result.assertions_passed += 1
            else:
                result.status = "failed"
                result.assertions_failed += 1
                logger.warning(
                    f"Expected status {test_case.expected_status}, "
                    f"got {result.response_status}"
                )

        # Check expected response (basic comparison)
        if test_case.expected_response and result.response_body:
            try:
                response_data = json.loads(result.response_body)

                # Simple key presence check
                for key in test_case.expected_response.keys():
                    if key in response_data:
                        result.assertions_passed += 1
                    else:
                        result.status = "failed"
                        result.assertions_failed += 1
                        logger.warning(f"Expected key '{key}' not found in response")

            except json.JSONDecodeError:
                logger.warning("Could not parse response as JSON")

        return result

    def execute_test_suite_sync(
        self, test_cases: List[TestCase], headers: Optional[Dict[str, str]] = None
    ) -> List[TestResult]:
        """
        Synchronous wrapper for executing tests.

        Args:
            test_cases: List of test cases
            headers: Default headers

        Returns:
            List of test results
        """
        return asyncio.run(self.execute_test_suite(test_cases, headers))

    def get_results_summary(self) -> Dict[str, Any]:
        """
        Get summary of test results.

        Returns:
            Summary dictionary
        """
        total = len(self.results)
        passed = sum(1 for r in self.results if r.status == "passed")
        failed = sum(1 for r in self.results if r.status == "failed")
        errors = sum(1 for r in self.results if r.status == "error")

        total_time = sum(r.response_time for r in self.results)
        avg_time = total_time / total if total > 0 else 0

        return {
            "total_tests": total,
            "passed": passed,
            "failed": failed,
            "errors": errors,
            "success_rate": f"{(passed / total * 100):.1f}%" if total > 0 else "N/A",
            "total_time": f"{total_time:.3f}s",
            "avg_time": f"{avg_time:.3f}s",
        }

    def get_failed_tests(self) -> List[TestResult]:
        """
        Get all failed test results.

        Returns:
            List of failed test results
        """
        return [r for r in self.results if r.status in ["failed", "error"]]

    def export_results(self, format: str = "json") -> str:
        """
        Export test results.

        Args:
            format: Export format (json, html, etc.)

        Returns:
            Exported results as string
        """
        result_dicts = [r.to_dict() for r in self.results]
        summary = self.get_results_summary()

        if format == "json":
            return json.dumps(
                {"summary": summary, "results": result_dicts},
                indent=2,
            )

        logger.warning(f"Format {format} not implemented, using JSON")
        return json.dumps(
            {"summary": summary, "results": result_dicts},
            indent=2,
        )

    def generate_html_report(self) -> str:
        """
        Generate HTML report of test results.

        Returns:
            HTML report as string
        """
        summary = self.get_results_summary()
        failed_tests = self.get_failed_tests()

        html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>API Test Results</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        .summary {{ background: #f0f0f0; padding: 15px; border-radius: 5px; margin-bottom: 20px; }}
        .passed {{ color: green; }}
        .failed {{ color: red; }}
        .error {{ color: orange; }}
        table {{ border-collapse: collapse; width: 100%; }}
        th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
        th {{ background-color: #4CAF50; color: white; }}
        tr:nth-child(even) {{ background-color: #f9f9f9; }}
    </style>
</head>
<body>
    <h1>API Test Execution Report</h1>
    <div class="summary">
        <p><strong>Total Tests:</strong> {summary['total_tests']}</p>
        <p><span class="passed"><strong>Passed:</strong> {summary['passed']}</span></p>
        <p><span class="failed"><strong>Failed:</strong> {summary['failed']}</span></p>
        <p><span class="error"><strong>Errors:</strong> {summary['errors']}</span></p>
        <p><strong>Success Rate:</strong> {summary['success_rate']}</p>
        <p><strong>Total Time:</strong> {summary['total_time']}</p>
    </div>

    <h2>Test Results</h2>
    <table>
        <tr>
            <th>Test Name</th>
            <th>Endpoint</th>
            <th>Status</th>
            <th>Response Time</th>
        </tr>
"""

        for result in self.results:
            status_class = result.status
            html += f"""
        <tr>
            <td>{result.test_case.name}</td>
            <td>{result.test_case.method} {result.test_case.endpoint}</td>
            <td><span class="{status_class}">{result.status.upper()}</span></td>
            <td>{result.response_time:.3f}s</td>
        </tr>
"""

        html += """
    </table>
</body>
</html>
"""
        return html

"""Phase 2 HTTP executor wrapper."""

from __future__ import annotations

from typing import Optional

from src.phase1.executor.http_executor import execute as execute_request
from src.phase1.models.request import ExecutionResult, IDORequest


class HttpExecutor:
    def __init__(self, timeout_seconds: int = 15, verify_ssl: bool = False, user_agent: str = "IDORadar/1.0 Security Scanner"):
        self.timeout_seconds = timeout_seconds
        self.verify_ssl = verify_ssl
        self.user_agent = user_agent

    async def execute(self, request: IDORequest) -> ExecutionResult:
        return await execute_request(
            request,
            timeout_seconds=self.timeout_seconds,
            verify_ssl=self.verify_ssl,
            user_agent=self.user_agent,
        )

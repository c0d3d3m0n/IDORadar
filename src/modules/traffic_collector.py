"""
Traffic Collector Service

Handles capturing, storing, and retrieving API traffic.
Works with the database to persist captured requests.
"""

from typing import Optional
from urllib.parse import urlparse, parse_qs

from sqlalchemy.orm import Session

from src.models.models import CapturedRequest, AuthType
from src.modules.auth_analyzer import AuthenticationAnalyzer


class TrafficCollector:
    """Captures and stores API traffic for analysis."""

    def __init__(self):
        self.auth_analyzer = AuthenticationAnalyzer()

    def capture_request(
        self,
        db: Session,
        project_id: int,
        method: str,
        url: str,
        request_headers: Optional[dict] = None,
        request_body: Optional[str] = None,
        response_status: Optional[int] = None,
        response_headers: Optional[dict] = None,
        response_body: Optional[str] = None,
        tags: Optional[list[str]] = None,
    ) -> CapturedRequest:
        """
        Capture a single API request/response pair and store it.
        """
        parsed = urlparse(url)
        path = parsed.path
        query_params = parse_qs(parsed.query) if parsed.query else None

        # Detect authentication type
        cookies = {}
        if request_headers:
            cookie_header = request_headers.get("Cookie") or request_headers.get("cookie")
            if cookie_header:
                cookies = self.auth_analyzer.extract_cookies_from_header(cookie_header)

        auth_type = self.auth_analyzer.detect_auth_type(
            headers=request_headers,
            cookies=cookies,
            query_params=query_params,
        )

        # Determine if endpoint is sensitive
        is_sensitive = self._is_sensitive_endpoint(path, method)

        captured = CapturedRequest(
            project_id=project_id,
            method=method.upper(),
            url=url,
            path=path,
            query_params=query_params,
            request_headers=request_headers,
            request_body=request_body,
            response_status=response_status,
            response_headers=response_headers,
            response_body=response_body,
            auth_type_detected=auth_type if auth_type != AuthType.UNKNOWN else None,
            is_sensitive=is_sensitive,
            tags=tags,
        )

        db.add(captured)
        db.commit()
        db.refresh(captured)
        return captured

    def capture_bulk(
        self,
        db: Session,
        project_id: int,
        requests_data: list[dict],
    ) -> list[CapturedRequest]:
        """Capture multiple requests at once."""
        captured_list = []
        for req_data in requests_data:
            captured = self.capture_request(
                db=db,
                project_id=project_id,
                **req_data,
            )
            captured_list.append(captured)
        return captured_list

    def get_captured_requests(
        self,
        db: Session,
        project_id: int,
        path_filter: Optional[str] = None,
        method_filter: Optional[str] = None,
        sensitive_only: bool = False,
        limit: int = 100,
        offset: int = 0,
    ) -> list[CapturedRequest]:
        """Retrieve captured requests with optional filtering."""
        query = db.query(CapturedRequest).filter(
            CapturedRequest.project_id == project_id
        )

        if path_filter:
            query = query.filter(CapturedRequest.path.ilike(f"%{path_filter}%"))
        if method_filter:
            query = query.filter(CapturedRequest.method == method_filter.upper())
        if sensitive_only:
            query = query.filter(CapturedRequest.is_sensitive.is_(True))

        return (
            query.order_by(CapturedRequest.captured_at.desc())
            .offset(offset)
            .limit(limit)
            .all()
        )

    def get_unique_endpoints(
        self, db: Session, project_id: int
    ) -> list[dict]:
        """Get unique endpoint paths with their methods."""
        results = (
            db.query(CapturedRequest.path, CapturedRequest.method)
            .filter(CapturedRequest.project_id == project_id)
            .distinct()
            .all()
        )
        return [{"path": r.path, "method": r.method} for r in results]

    @staticmethod
    def _is_sensitive_endpoint(path: str, method: str) -> bool:
        """
        Heuristic to determine if an endpoint is likely sensitive.
        Looks for patterns indicating user data, payments, admin actions.
        """
        sensitive_patterns = [
            r"/user[s]?/\d+",
            r"/profile",
            r"/account",
            r"/order[s]?/\d+",
            r"/payment",
            r"/admin",
            r"/settings",
            r"/billing",
            r"/invoice",
            r"/document[s]?/\d+",
            r"/file[s]?/\d+",
            r"/message[s]?/\d+",
            r"/report[s]?/\d+",
        ]
        import re
        path_lower = path.lower()
        for pattern in sensitive_patterns:
            if re.search(pattern, path_lower):
                return True

        # Write operations on data endpoints are sensitive
        if method.upper() in ("PUT", "PATCH", "DELETE") and re.search(
            r"/\d+", path
        ):
            return True

        return False

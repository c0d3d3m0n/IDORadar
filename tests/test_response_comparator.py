"""Tests for the Response Comparator module."""

from src.modules.response_comparator import ResponseComparator


comparator = ResponseComparator()


class TestBasicComparison:

    def test_both_success_similar_body_is_suspicious(self):
        result = comparator.compare(
            original_status=200,
            modified_status=200,
            original_body='{"id": 101, "name": "Alice", "email": "alice@example.com"}',
            modified_body='{"id": 101, "name": "Alice", "email": "alice@example.com"}',
        )
        assert result.is_suspicious is True
        assert result.confidence_score >= 40

    def test_denied_access_not_suspicious(self):
        result = comparator.compare(
            original_status=200,
            modified_status=403,
            original_body='{"id": 101, "name": "Alice"}',
            modified_body='{"error": "Forbidden"}',
        )
        assert result.is_suspicious is False

    def test_unauthorized_not_suspicious(self):
        result = comparator.compare(
            original_status=200,
            modified_status=401,
            original_body='{"data": "secret"}',
            modified_body='{"error": "Unauthorized"}',
        )
        assert result.is_suspicious is False

    def test_success_with_different_body(self):
        result = comparator.compare(
            original_status=200,
            modified_status=200,
            original_body='{"id": 101, "name": "Alice"}',
            modified_body='{"error": "not found"}',
        )
        # Low similarity, may or may not be suspicious
        assert result.body_similarity < 0.5


class TestSensitiveFieldDetection:

    def test_detects_email_in_response(self):
        result = comparator.compare(
            original_status=200,
            modified_status=200,
            original_body='{"email": "a@b.com"}',
            modified_body='{"email": "a@b.com", "phone": "1234567890"}',
        )
        assert result.data_leaked is True

    def test_no_sensitive_fields(self):
        result = comparator.compare(
            original_status=200,
            modified_status=403,
            original_body='{"status": "ok"}',
            modified_body='{"error": "forbidden"}',
        )
        assert result.data_leaked is False


class TestCrossUserComparison:

    def test_identical_cross_user_is_idor(self):
        result = comparator.compare_cross_user(
            user_a_body='{"id": 101, "name": "Alice", "email": "alice@test.com"}',
            user_b_body='{"id": 101, "name": "Alice", "email": "alice@test.com"}',
            cross_status=200,
        )
        assert result.is_suspicious is True
        assert result.confidence_score >= 70

    def test_denied_cross_user_not_suspicious(self):
        result = comparator.compare_cross_user(
            user_a_body='{"id": 101}',
            user_b_body=None,
            cross_status=403,
        )
        assert result.is_suspicious is False

    def test_different_data_low_confidence(self):
        result = comparator.compare_cross_user(
            user_a_body='{"id": 101, "name": "Alice"}',
            user_b_body='{"id": 202, "name": "Bob"}',
            cross_status=200,
        )
        assert result.confidence_score < 70

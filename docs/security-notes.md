# Security Notes

IDORadar is a security testing tool. Treat its database and logs as sensitive because it can store target application tokens, captured request bodies, response bodies, and vulnerability evidence.

## Authorized Use Only

Only test applications and APIs where you have explicit permission. Unauthorized scanning can be illegal and harmful.

## Secrets

Protect these values:

- Platform `SECRET_KEY`
- Target application JWTs
- API keys
- Session cookies
- OAuth tokens
- Captured request/response data

## Current Sensitive Storage Considerations

- `AuthConfig.token_value` stores target tokens in the database as plain text.
- `CapturedRequest` can store sensitive headers, bodies, and responses.
- Swagger environment variables can be marked sensitive in the in-memory environment manager.
- Swagger-related database models exist, but current route persistence is not fully wired.

## Recommended Hardening

- Encrypt stored target tokens and sensitive captured traffic.
- Mask tokens in reports and logs.
- Restrict CORS origins.
- Add role-based access control if multiple platform roles are introduced.
- Add rate limiting to auth endpoints.
- Add audit logging for scan execution and report access.
- Ensure generated HTML reports escape untrusted content.
- Do not expose debug mode in production.

## Operational Safety

Automated authorization testing sends modified requests to target APIs. Configure test scope carefully:

- Use test environments when possible.
- Avoid destructive endpoints unless explicitly intended.
- Prefer read-only tokens for discovery.
- Add allowlists or endpoint filters before broad execution.
- Review generated tests before running them against production systems.

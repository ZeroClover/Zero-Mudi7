# dashboard-platform Specification

## Purpose

Provides the containerized Home Lab runtime, persistent single-volume state storage, real-time server-to-browser event streaming, fail-closed single-admin authentication baseline with optional reverse-proxy bypass, and unconditional PII/secret protection across logs and default UI views.

## Requirements

### Requirement: Containerized Single-Service Runtime
The system SHALL package the web frontend and backend server into a single container image supporting `linux/amd64` and `linux/arm64` based on a currently supported Linux distribution that runs as a non-root user, serves both the UI and API over a single configurable HTTP port, persists all database and encryption state under a single mounted `/data` directory, verifies encryption master-key consistency on startup, includes `sh`, `bash`, `curl`, and `jq` for container-local shell automation, and exposes an unauthenticated liveness endpoint at `GET /healthz`.

#### Scenario: Container starts cleanly with empty data volume
- **WHEN** the container starts with an empty `/data` directory and valid authentication configuration
- **THEN** the system initializes its local database, encryption key, and key-verification canary in `/data`, serves the web application and API on the configured port as a non-root process, and returns HTTP `200` on `GET /healthz`

#### Scenario: Container restarts without losing state
- **WHEN** the container restarts with the same `/data` volume and matching master key
- **THEN** all saved credentials, multi-path router settings, synchronized SMS history, automation rules, and execution audit logs remain intact

#### Scenario: Container refuses startup on mismatched encryption master key
- **WHEN** the container starts against an existing `/data` volume with an `APP_SECRET_KEY` that cannot decrypt the stored key-verification canary
- **THEN** the system exits with a clear configuration error rather than starting with unreadable credentials

### Requirement: Home Lab Admin Authentication Baseline
The system SHALL refuse to start unless either `DASHBOARD_PASSWORD` or `AUTH_DISABLED=true` is explicitly configured; when `DASHBOARD_PASSWORD` is configured, the system SHALL enforce single-administrator password login using `HttpOnly` `SameSite=Lax` signed session cookies, and when `AUTH_DISABLED=true` is configured, the system SHALL bypass browser login for reverse-proxy deployments while still requiring valid Bearer token authentication on inbound webhook endpoints.

#### Scenario: Missing authentication configuration fails fast at startup
- **WHEN** the server starts with neither `DASHBOARD_PASSWORD` nor `AUTH_DISABLED=true` set
- **THEN** the process terminates immediately with a startup error explaining how to configure authentication

#### Scenario: Unauthenticated request blocked when password auth is enabled
- **WHEN** `AUTH_DISABLED` is not enabled and an unauthenticated client requests a protected dashboard API endpoint
- **THEN** the system rejects the request with HTTP `401 Unauthorized`

#### Scenario: Valid administrator login establishes session
- **WHEN** the administrator submits the configured `DASHBOARD_PASSWORD` to the login endpoint
- **THEN** the system issues an `HttpOnly` `SameSite=Lax` session cookie and grants access to dashboard views and APIs

#### Scenario: Reverse-proxy mode bypasses browser login without opening inbound webhooks
- **WHEN** `AUTH_DISABLED=true` is configured
- **THEN** browser UI and dashboard API requests succeed without a login prompt, while `POST /api/webhooks/router/sms` still rejects requests lacking a valid inbound webhook token

### Requirement: Real-Time Browser Event Streaming
The system SHALL push live updates for router multi-path connection transitions, cellular telemetry refreshes, SIM slot switch progress, newly synchronized or sent SMS messages, and automation rule executions to connected browser clients in real time without requiring manual page refreshes.

#### Scenario: Browser receives live update on state change
- **WHEN** a browser session has an active event stream and a new SMS arrives or the active SIM slot changes
- **THEN** the system pushes the corresponding event payload to the browser within 2 seconds of backend ingestion and updates the visible UI state automatically

### Requirement: Default UI PII Masking and Unconditional Log Redaction
The system SHALL mask sensitive subscriber and hardware identifiers (`ICCID`, `IMSI`, `IMEI`, `EID`, and `MSISDN`) by default in the UI until explicitly toggled visible by the user, and SHALL unconditionally redact credential secrets, subscriber/hardware identifiers (`ICCID`, `IMSI`, `IMEI`, `EID`, `MSISDN`), phone numbers, and SMS message bodies from container logs across all log levels, including debug mode.

#### Scenario: Sensitive SIM identifiers are masked on initial page render
- **WHEN** the user opens the cellular overview page
- **THEN** `ICCID`, `IMSI`, `IMEI`, `EID`, and SIM phone numbers are rendered in masked form until the user clicks the reveal toggle

#### Scenario: Container logs omit secrets, phone numbers, and SMS bodies even in debug mode
- **WHEN** debug logging is enabled and an incoming SMS containing a verification code triggers an automation rule using encrypted credentials
- **THEN** container standard output and error logs record event IDs and execution statuses without printing raw credential secrets, subscriber IDs, phone numbers, or SMS body contents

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

### Requirement: Dashboard Primary Navigation with Settings and Automation Hub
The system SHALL organize primary top-level navigation into **Cellular** (`/`), **SMS Center** (`/sms`), **Automation** (`/automation`), **Credentials** (`/credentials`), and **Settings** (`/settings`), replacing the standalone **Router Pool** top-level navigation item with **Settings**. **Settings** SHALL present tabbed sections including **Router Pool** and **Security** (administrator password management), and **Automation** SHALL route to the multi-view Automation Hub defined in `sms-automation-engine`.

#### Scenario: Operator navigates to Router Pool and Security tabs under Settings
- **WHEN** an authenticated administrator clicks **Settings** in the primary navigation bar
- **THEN** the dashboard opens `/settings` displaying **Router Pool** and **Security** tabs, and no separate **Router Pool** top-level menu item is shown

#### Scenario: Operator navigates to Automation Hub from primary navigation
- **WHEN** an authenticated administrator clicks **Automation** in the primary navigation bar
- **THEN** the dashboard opens `/automation` and highlights **Automation** as active across `/automation`, `/automation/rules`, `/automation/webhooks`, and `/automation/audit`

### Requirement: Home Lab Admin Authentication Baseline
The system SHALL enforce fail-closed single-administrator authentication backed by a salted slow cryptographic password hash (supporting arbitrary-length passwords up to 1024 bytes) persisted in `/data`: on startup, unless `AUTH_DISABLED=true`, the system SHALL refuse to start if no administrator password hash exists in `/data` and `DASHBOARD_PASSWORD` is unset. When no stored password hash exists yet, `DASHBOARD_PASSWORD` SHALL initialize the persisted password hash; once a password hash is persisted in `/data`, it SHALL take precedence over `DASHBOARD_PASSWORD` across container restarts (allowing `DASHBOARD_PASSWORD` to remain unchanged or be omitted after initialization). Setting `RESET_DASHBOARD_PASSWORD=true` SHALL always require a non-empty `DASHBOARD_PASSWORD` (refusing startup otherwise), replace the stored password hash, invalidate all prior session cookies (taking effect even if `AUTH_DISABLED=true` is also set so re-enabling auth later uses the reset password), emit a startup warning that the flag resets the password on every restart until unset, and display an active-reset warning banner in **Settings → Security**. When password authentication is active, the system SHALL enforce login using `HttpOnly` `SameSite=Lax` signed session cookies and SHALL provide an authenticated administrator password change flow in **Settings → Security** (`PUT /api/auth/password`, requiring `Content-Type: application/json` and an authenticated session) that verifies the current password, enforces a minimum new password length of 8 Unicode characters (maximum 1024 bytes), updates the persisted password hash, invalidates all other active session cookies, terminates all open `/api/events` SSE streams so revoked sessions stop receiving live telemetry immediately, and re-issues a fresh session cookie for the current browser session. When `AUTH_DISABLED=true` is configured, the system SHALL bypass browser login for reverse-proxy deployments, disable password changes (`HTTP 400`), and STILL require valid Bearer token authentication on all inbound webhook endpoints (`/api/webhooks/router/sms` and `/api/webhooks/inbound/{rule_id}`).

#### Scenario: Missing authentication configuration fails fast at startup
- **WHEN** the server starts against an empty `/data` directory with neither `DASHBOARD_PASSWORD` nor `AUTH_DISABLED=true` set
- **THEN** the process terminates immediately with a startup error explaining how to configure authentication

#### Scenario: Unauthenticated request blocked when password auth is enabled
- **WHEN** `AUTH_DISABLED` is not enabled and an unauthenticated client requests a protected dashboard API endpoint
- **THEN** the system rejects the request with HTTP `401 Unauthorized`

#### Scenario: Valid administrator login establishes session
- **WHEN** the administrator submits the active administrator password (bootstrapped from `DASHBOARD_PASSWORD` or updated via **Settings → Security**) to the login endpoint
- **THEN** the system issues an `HttpOnly` `SameSite=Lax` session cookie and grants access to dashboard views and APIs

#### Scenario: Administrator changes password in Settings and revokes other sessions and SSE streams
- **WHEN** an authenticated administrator submits their valid current password and a new password (`>= 8` Unicode characters) in **Settings → Security** while another browser holds an active session cookie and open `/api/events` SSE stream, and the container later restarts with the original bootstrap `DASHBOARD_PASSWORD` environment variable still set
- **THEN** the system updates the persisted password hash, disconnects active SSE streams and invalidates session cookies from other devices while keeping the current session authenticated, rejects logins using the old password, and continues accepting the UI-changed password after restart

#### Scenario: Incorrect current password rejected during password change
- **WHEN** an authenticated administrator submits an incorrect current password to `PUT /api/auth/password`
- **THEN** the system rejects the request with HTTP `400 Bad Request` without modifying the stored password hash or invalidating active sessions

#### Scenario: Explicit environment reset overrides persisted password
- **WHEN** the container starts with `RESET_DASHBOARD_PASSWORD=true` and a non-empty `DASHBOARD_PASSWORD` (including passwords longer than 72 bytes)
- **THEN** the system replaces the persisted administrator password hash with the hash of `DASHBOARD_PASSWORD`, invalidates all previously issued session cookies, logs a warning to unset `RESET_DASHBOARD_PASSWORD`, and surfaces a warning in **Settings → Security**

#### Scenario: Reverse-proxy mode bypasses browser login without opening inbound webhooks
- **WHEN** `AUTH_DISABLED=true` is configured
- **THEN** browser UI and dashboard API requests succeed without a login prompt, **Settings → Security** indicates password authentication is disabled and rejects `PUT /api/auth/password` with HTTP `400`, and both `POST /api/webhooks/router/sms` and `/api/webhooks/inbound/{rule_id}` still reject requests lacking a valid inbound webhook Bearer token

### Requirement: Real-Time Browser Event Streaming
The system SHALL push live updates for router multi-path connection transitions, cellular telemetry refreshes, SIM slot switch progress, newly synchronized or sent SMS messages, and automation rule executions to connected browser clients in real time without requiring manual page refreshes.

#### Scenario: Browser receives live update on state change
- **WHEN** a browser session has an active event stream and a new SMS arrives or the active SIM slot changes
- **THEN** the system pushes the corresponding event payload to the browser within 2 seconds of backend ingestion and updates the visible UI state automatically

### Requirement: Default UI PII Masking and Unconditional Log Redaction
The system SHALL mask sensitive subscriber and hardware identifiers (`ICCID`, `IMSI`, `IMEI`, `EID`, and `MSISDN`) as well as Inbound Webhook Bearer tokens by default in the UI until explicitly toggled visible by the user, and SHALL unconditionally redact credential secrets, administrator passwords (including current/new password inputs), Outbound Webhook URLs and auth secrets, Inbound Webhook Bearer tokens and request bodies, active HTTP probe response bodies, subscriber/hardware identifiers (`ICCID`, `IMSI`, `IMEI`, `EID`, `MSISDN`), phone numbers, and SMS message bodies from container logs across all log levels, including debug mode.

#### Scenario: Sensitive SIM identifiers are masked on initial page render
- **WHEN** the user opens the cellular overview page
- **THEN** `ICCID`, `IMSI`, `IMEI`, `EID`, and SIM phone numbers are rendered in masked form until the user clicks the reveal toggle

#### Scenario: Inbound webhook Bearer tokens are masked by default in the UI
- **WHEN** the user opens the **Automation → Webhooks** inbound webhook panel
- **THEN** configured inbound webhook Bearer tokens are rendered in masked form until the user clicks the reveal toggle

#### Scenario: Container logs omit secrets, phone numbers, and SMS bodies even in debug mode
- **WHEN** debug logging is enabled and an incoming SMS, authenticated inbound webhook, active HTTP probe, or password change occurs
- **THEN** container standard output and error logs record event IDs and execution statuses without printing raw passwords, credential/webhook secrets, decrypted URLs, inbound/probe payloads, subscriber IDs, phone numbers, or SMS body contents

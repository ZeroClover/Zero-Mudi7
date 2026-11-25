# credential-vault Specification

## Purpose

Provides a standalone Credential Vault page (`/credentials`) managing self-contained, encrypted external connection profiles (`ssh` and `webhook`) with write-only secret handling, one-click server-side duplication, connectivity verification, and reference-integrity protection.

## Requirements

### Requirement: Standalone Credential Vault Page and Unified SSH Credential
The system SHALL provide a dedicated Credential Vault page (`/credentials`) and API managing a single unified `ssh` credential type that bundles target endpoint and authentication parameters into one reusable entity: `name` (required), `host` (required hostname or IP address), `port` (optional, defaulting to `22`), `username` (optional, defaulting to `"root"`), `password` (optional secret), `private_key` (optional secret), `passphrase` (optional secret for encrypted private keys), and `shell` (`sh`, `bash`, `zsh`, or `fish`, defaulting to `sh`). The system MUST reject creating or updating an `ssh` credential unless at least one authentication secret (`password` or `private_key`) remains configured.

#### Scenario: Create SSH credential on standalone page and reuse across consumers
- **WHEN** the user opens `/credentials` and creates an `ssh` credential with `name`, `host`, and `private_key` while omitting `port`, `username`, `password`, and `shell`
- **THEN** the system saves the credential with `port = 22`, `username = "root"`, and `shell = "sh"`, and makes it selectable in both Router Multi-Path Settings and External SSH Shell Actions without re-entering host or authentication details

#### Scenario: Reject SSH credential lacking both password and private key
- **WHEN** the user attempts to create or update an `ssh` credential where both `password` and `private_key` are empty
- **THEN** the system rejects the request with a validation error stating that at least one authentication method is required

#### Scenario: Dual-method SSH credential prioritizes key authentication
- **WHEN** an `ssh` credential has both `private_key` and `password` configured and connects to the target host
- **THEN** the system attempts public-key authentication first and falls back to password authentication if public-key authentication is not accepted

### Requirement: Unified Self-Contained Webhook Credential with Encrypted URL Storage
The system SHALL provide a self-contained `webhook` credential type in `/credentials` that bundles target delivery endpoint and authentication into one reusable entity: `name` (required), `url` (required secret HTTP/HTTPS URL, supporting optional `{{secret.token}}` placeholders as well as pasted opaque token-bearing URLs), `method` (`GET`, `POST`, or `PUT`, defaulting to `POST`), non-secret request headers, optional secret authentication parameters (`none`, Bearer/URL token, Basic auth credentials, or secret header values), and an optional default payload template.

#### Scenario: Create Webhook credential with pasted token-bearing URL or placeholder
- **WHEN** the user creates a `webhook` credential by pasting `url = "https://api.telegram.org/botSYNTHETIC_TOKEN/sendMessage"` (or using `{{secret.token}}`)
- **THEN** the system encrypts the full `url` inside secret storage, exposes only a redacted `url_preview` (`https://api.telegram.org/•••`) on subsequent read and duplicate API responses, and preserves the encrypted `url` server-side when duplicated in `inherit` mode

### Requirement: Encryption at Rest and Write-Only Secret Handling
The system SHALL encrypt all secret credential fields (`password`, `private_key`, `passphrase`, `webhook` `url`, Bearer/URL tokens, Basic auth passwords, and secret headers) at rest using authenticated encryption (`AES-256-GCM`) and SHALL NEVER return plaintext secret values in any API response or error diagnostic after creation or update, returning only non-sensitive fields, redacted `url_preview`, boolean presence flags (`has_password`, `has_private_key`, `has_passphrase`, `has_url`, `has_token`, `has_basic_pass`, `secret_header_keys`), key fingerprints, and referencing entities.

#### Scenario: Fetching saved credentials omits all plaintext secrets and full webhook URLs
- **WHEN** a client requests the credential list or a single saved `ssh` or `webhook` credential via the API
- **THEN** the response includes non-sensitive connection fields, `url_preview`, and secret-presence metadata only, omitting raw `password`, `private_key`, `passphrase`, full `webhook` `url`, tokens, and secret header values

### Requirement: Server-Side Secret-Preserving Credential Duplication and Update
The system SHALL provide a `Duplicate` action on any existing `ssh` or `webhook` credential (as well as secret-preserving `Update` on existing credentials) using `inherit`, `replace`, and `clear` secret semantics so unmodified encrypted secrets are copied server-side without exposing plaintext to the browser, and SHALL automatically clear any inherited `known_host_key` whenever `host` or `port` is changed unless the user explicitly provides a host key.

#### Scenario: Duplicate Mudi 7 LAN SSH credential to Tailscale IP without re-entering private key
- **WHEN** the user triggers `Duplicate` on `"Mudi 7 - LAN"`, changes `name` to `"Mudi 7 - Tailscale"` and `host` to a different IP while leaving `private_key` set to `inherit`, and submits
- **THEN** the system creates `"Mudi 7 - Tailscale"` copying the encrypted `private_key` server-side and clearing the source host's pinned `known_host_key` so the new IP pins cleanly on first connect

#### Scenario: Override or clear secret field during duplication
- **WHEN** the user duplicates an existing credential and replaces `password` or clears an optional secret while keeping required authentication valid
- **THEN** the new credential persists the updated secret state without modifying the source credential

### Requirement: SSH Host Key Pinning and Credential Connectivity Testing
The system SHALL pin a target SSH server's host public key upon first successful connection (Trust On First Use) or validate against an optional user-supplied host public key, reject subsequent connections if the remote host key changes until the user explicitly resets or updates the pinned key, and provide an on-demand `Test` action for both `ssh` and `webhook` credentials.

#### Scenario: Reject SSH connection on unexpected host key change
- **WHEN** an `ssh` credential has a pinned host key and the target server presents a different host public key
- **THEN** the system aborts the SSH handshake and surfaces a host-key mismatch error until the administrator explicitly resets or updates the host key on that credential

#### Scenario: On-demand credential test reports live result
- **WHEN** the user clicks `Test` on an `ssh` or `webhook` credential
- **THEN** the system executes a live SSH probe or HTTP request (redacting any secret tokens from diagnostic messages) and returns reachability status and round-trip latency

### Requirement: Credential Reference Tracking and Deletion Protection
The system SHALL display every active consumer referencing each credential (router multi-path pool entries and automation rule actions), trigger connector refresh when an active router credential is updated, and block deleting any credential that has one or more active references.

#### Scenario: Block deletion of credential referenced by router pool or automation rule
- **WHEN** the user attempts to delete a credential currently referenced by the router multi-path pool or an automation rule action
- **THEN** the system rejects the deletion with HTTP `409 Conflict` and lists all referencing items

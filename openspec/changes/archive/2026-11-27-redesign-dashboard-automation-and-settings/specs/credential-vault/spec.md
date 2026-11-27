# Spec Delta: credential-vault

## ADDED Requirements

### Requirement: SSH Credential Encryption at Rest and Write-Only Secret Handling
The system SHALL encrypt all SSH secret credential fields (`password`, `private_key`, and `passphrase`) at rest using authenticated encryption (`AES-256-GCM`) and SHALL NEVER return plaintext secret values in any API response or error diagnostic after creation or update, returning only non-sensitive connection fields, boolean presence flags (`has_password`, `has_private_key`, `has_passphrase`), key fingerprints, and referencing entities.

#### Scenario: Fetching saved SSH credentials omits all plaintext secrets
- **WHEN** a client requests the credential list or a single saved `ssh` credential via `/api/credentials`
- **THEN** the response includes non-sensitive connection fields and secret-presence metadata only, omitting raw `password`, `private_key`, and `passphrase`

## MODIFIED Requirements

### Requirement: Standalone Credential Vault Page and Unified SSH Credential
The system SHALL provide a dedicated Credential Vault page (`/credentials`) and API (`/api/credentials`) managing exclusively a single unified `ssh` credential type that bundles target endpoint and authentication parameters into one reusable entity: `name` (required), `host` (required hostname or IP address), `port` (optional, defaulting to `22`), `username` (optional, defaulting to `"root"`), `password` (optional secret), `private_key` (optional secret), `passphrase` (optional secret for encrypted private keys), and `shell` (`sh`, `bash`, `zsh`, or `fish`, defaulting to `sh`). The system MUST reject creating or updating an `ssh` credential unless at least one authentication secret (`password` or `private_key`) remains configured, and MUST reject non-`ssh` credential types (including `webhook`) on `/api/credentials` with HTTP `400 Bad Request`.

#### Scenario: Create SSH credential on standalone page and reuse across consumers
- **WHEN** the user opens `/credentials` and creates an `ssh` credential with `name`, `host`, and `private_key` while omitting `port`, `username`, `password`, and `shell`
- **THEN** the system saves the credential with `port = 22`, `username = "root"`, and `shell = "sh"`, and makes it selectable in both Settings → Router Pool and Automation External SSH Shell Actions without re-entering host or authentication details

#### Scenario: Reject SSH credential lacking both password and private key
- **WHEN** the user attempts to create or update an `ssh` credential where both `password` and `private_key` are empty
- **THEN** the system rejects the request with a validation error stating that at least one authentication method is required

#### Scenario: Reject webhook credential creation through Credential Vault API
- **WHEN** a client submits `POST /api/credentials` with `type = "webhook"`
- **THEN** the system rejects the request with HTTP `400 Bad Request` indicating that only `ssh` credentials are managed in Credential Vault

#### Scenario: Dual-method SSH credential prioritizes key authentication
- **WHEN** an `ssh` credential has both `private_key` and `password` configured and connects to the target host
- **THEN** the system attempts public-key authentication first and falls back to password authentication if public-key authentication is not accepted

### Requirement: Server-Side Secret-Preserving Credential Duplication and Update
The system SHALL provide a `Duplicate` action on any existing `ssh` credential (as well as secret-preserving `Update` on existing credentials) using `inherit`, `replace`, and `clear` secret semantics so unmodified encrypted secrets are copied server-side without exposing plaintext to the browser, and SHALL automatically clear any inherited `known_host_key` whenever `host` or `port` is changed unless the user explicitly provides a host key.

#### Scenario: Duplicate Mudi 7 LAN SSH credential to Tailscale IP without re-entering private key
- **WHEN** the user triggers `Duplicate` on `"Mudi 7 - LAN"`, changes `name` to `"Mudi 7 - Tailscale"` and `host` to a different IP while leaving `private_key` set to `inherit`, and submits
- **THEN** the system creates `"Mudi 7 - Tailscale"` copying the encrypted `private_key` server-side and clearing the source host's pinned `known_host_key` so the new IP pins cleanly on first connect

#### Scenario: Override or clear secret field during duplication
- **WHEN** the user duplicates an existing `ssh` credential and replaces `password` or clears an optional secret while keeping required authentication valid
- **THEN** the new credential persists the updated secret state without modifying the source credential

### Requirement: SSH Host Key Pinning and Credential Connectivity Testing
The system SHALL pin a target SSH server's host public key upon first successful connection (Trust On First Use) or validate against an optional user-supplied host public key, reject subsequent connections if the remote host key changes until the user explicitly resets or updates the pinned key, and provide an on-demand `Test` action for `ssh` credentials.

#### Scenario: Reject SSH connection on unexpected host key change
- **WHEN** an `ssh` credential has a pinned host key and the target server presents a different host public key
- **THEN** the system aborts the SSH handshake and surfaces a host-key mismatch error until the administrator explicitly resets or updates the host key on that credential

#### Scenario: On-demand credential test reports live result
- **WHEN** the user clicks `Test` on an `ssh` credential
- **THEN** the system executes a live SSH probe (redacting any secrets from diagnostic messages) and returns reachability status, host key fingerprint, and round-trip latency

### Requirement: Credential Reference Tracking and Deletion Protection
The system SHALL display every active consumer referencing each `ssh` credential (Settings → Router Pool entries and Automation `exec_shell` `external_ssh` rule actions), trigger connector refresh when an active router credential is updated, and block deleting any `ssh` credential that has one or more active references.

#### Scenario: Block deletion of credential referenced by router pool or automation rule
- **WHEN** the user attempts to delete an `ssh` credential currently referenced by the router multi-path pool or an automation rule `exec_shell` action
- **THEN** the system rejects the deletion with HTTP `409 Conflict` and lists all referencing items

## REMOVED Requirements

### Requirement: Encryption at Rest and Write-Only Secret Handling
**Reason**: Combined SSH and Webhook secret-handling requirement is split after relocating Outbound Webhooks out of Credential Vault.
**Migration**: SSH secret encryption and write-only handling is governed by `SSH Credential Encryption at Rest and Write-Only Secret Handling` in `credential-vault`; Outbound Webhook URL and secret encryption is governed by `Outbound Webhook Management with Rule ID and Encrypted Secrets` in `sms-automation-engine`.

### Requirement: Unified Self-Contained Webhook Credential with Encrypted URL Storage
**Reason**: Outbound Webhook management is relocated from Credential Vault (`/credentials`) to **Automation → Webhooks** (`/automation/webhooks`) alongside Inbound Webhook management, and requires a unique `rule_id` for rule expressions.
**Migration**: Manage Outbound Webhooks under **Automation → Webhooks** (`/automation/webhooks` and `/api/automation/webhooks/outbound`). Existing `webhook` rows in `/data/mudi7.db` are migrated automatically to Outbound Webhooks on startup while preserving their IDs so existing rule actions remain valid.

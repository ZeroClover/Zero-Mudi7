# Proposal

## Why

The current Mudi 7 Dashboard constrains automation to inbound SMS events only, splits webhook configuration inside the Credential Vault without supporting inbound triggers or active HTTP health checks, and exposes Router Pool as a top-level menu with no room for broader dashboard administration such as changing the administrator password. Redesigning Automation into a multi-view hub (Overview, Rules, Webhooks, Audit Log) with trigger/schedule execution, cellular availability and active HTTP request conditions, and consolidating Router Pool and administrator password management under Settings makes the dashboard a complete self-contained operations console.

## What Changes

- **Redesign Automation Navigation & Overview**:
  - Convert the top-level **Automation** menu (`/automation`) into an **Overview** dashboard summarizing automation rules, webhook inventory, and recent execution health.
  - Add three Automation sub-menus: **Rules** (`/automation/rules`), **Webhooks** (`/automation/webhooks`), and **Audit Log** (`/automation/audit`).
- **Consolidate Outbound Webhooks and Add Inbound Webhooks**:
  - **BREAKING**: Move Outbound Webhook management out of **Credential Vault** (`/credentials`) into **Automation → Webhooks**; `/credentials` becomes SSH-credential-only and `/api/credentials` no longer manages `webhook` records.
  - Require a unique `rule_id` on every Outbound Webhook (`^[a-z0-9](?:[a-z0-9_]*[a-z0-9])?$`, 1–64 chars: lowercase letters, digits, underscores, with no leading or trailing underscore) for direct use in rule expressions.
  - Add **Inbound Webhook** management under **Automation → Webhooks** with unique `rule_id` (same identifier constraints), rotatable `AES-256-GCM`-encrypted Bearer token, and external receiver endpoint `/api/webhooks/inbound/{rule_id}`.
- **Generalize Rules into Triggered vs. Scheduled (Cron) Modes**:
  - Replace the SMS-locked rule model with two automation kinds:
    - **Triggered** (`trigger`): bound to a selected trigger source (**Inbound SMS** or **Inbound Webhook**, targeting a specific inbound webhook or any inbound webhook). Update editor copy from incoming-SMS-only phrasing to trigger-condition phrasing ("When trigger conditions match…").
    - **Scheduled** (`schedule`): driven by an **Extended Cron** scheduler (standard 5-field without seconds plus `@daily`/`@hourly`/`@every` descriptors, enforcing a 1-minute minimum firing interval) with built-in timer presets (**Daily**, **Hourly**, **Every 10 minutes**, **Every minute**, and **Custom Cron Expression**).
  - Enforce context-scoped DSL validation: scheduled rules forbid all Inbound SMS (`sms.*`) and Inbound Webhook (`webhook.*`) fields; trigger rules expose only fields belonging to their selected trigger source alongside cellular and active-request fields.
- **Add Cellular Availability and Active HTTP Probe Conditions**:
  - Add cellular availability boolean fields:
    - **Slot availability**: valid SIM present in `Slot 1` (`cellular.slot1.sim_available`), valid SIM or eSIM profile in `Slot 2` (`cellular.slot2.sim_available`), and built-in eSIM profile presence (`cellular.esim.available` — at least one installed profile).
    - **Base station registration**: `cellular.slot1.registered` and `cellular.slot2.registered`.
    - **Data network availability**: `cellular.slot1.data_available` and `cellular.slot2.data_available` (slot holds active data bearer with up L3 interface and assigned IP address).
  - Add active HTTP request conditions reusing configured Outbound Webhooks across two execution locations:
    - **On Router** (via Mudi 7 SSH): `on_router_request_status.<rule_id>` (`Int`) and `on_router_request_body.<rule_id>` (`String`).
    - **On Device / Local Container**: `on_device_request_status.<rule_id>` (`Int`) and `on_device_request_body.<rule_id>` (`String`).
  - Status-code fields support all 8 comparison/set operators (`eq`, `ne`, `gt`, `lt`, `ge`, `le`, `in`, and `not in` in both infix and prefix forms); body fields support RE2 regular expression matching (`matches` and `not matches` in both infix and prefix forms).
  - Defer active HTTP request evaluation in trigger rules via two-phase three-valued partial evaluation so passive conditions are always evaluated before firing any active probe.
- **Streamline Rule Actions & Generalize Audit Log**:
  - Replace the four separate add-action buttons in the rule editor with a single unified **Add Action** button/picker.
  - Generalize action templates, shell environment variables (retaining `SMS_MATCH_0..9` for `inbound_sms` rules alongside context-neutral `MATCH_0..9`), dry-run simulation, and non-content execution audit logs to support `inbound_sms`, `inbound_webhook`, and `schedule` contexts.
- **Replace "Router Pool" with "Settings" & Add Admin Password Change**:
  - **BREAKING**: Replace top-level **Router Pool** navigation (`/router`) with **Settings** (`/settings`), placing **Router Pool** (including the router SMS wakeup hook) as a tab inside Settings alongside a new **Security** tab.
  - Allow changing the administrator password from Settings → Security, persisting a salted Argon2id password hash in SQLite so `DASHBOARD_PASSWORD` serves as the initial bootstrap password, UI-changed passwords survive container restarts, existing sessions and SSE streams on other devices are invalidated, and an explicit `RESET_DASHBOARD_PASSWORD=true` recovery path restores password control via environment variable.

### Non-Goals

- Removing or replacing the router's optional `/api/webhooks/router/sms` SMS spool wakeup hook (it stays under Settings → Router Pool).
- Adding multi-user accounts, RBAC, or external OIDC/SSO identity providers.
- Allowing unauthenticated inbound automation webhooks (all inbound webhooks require Bearer token authentication even when `AUTH_DISABLED=true`).
- Downloading, editing, or deleting eSIM profiles.

## Capabilities

### New Capabilities

<!-- None: all new behaviors extend existing dashboard capabilities cleanly without creating overlapping spec silos. -->

### Modified Capabilities

- `sms-automation-engine`: Redesign into a multi-view Automation hub (Overview, Rules, Webhooks, Audit Log) supporting Outbound Webhooks with `rule_id`, Inbound Webhooks with `rule_id` and Bearer auth, Triggered (`inbound_sms` / `inbound_webhook`) vs. Scheduled (extended Cron) rules, cellular availability and `on_router_request_*` / `on_device_request_*` active HTTP probe fields with deferred evaluation, context-scoped DSL validation, unified "Add Action" UI, and trigger-generalized audit logs.
- `credential-vault`: Restrict Credential Vault (`/credentials` and `/api/credentials`) strictly to `ssh` credentials after relocating Outbound Webhooks to Automation → Webhooks.
- `dashboard-platform`: Replace top-level Router Pool nav with Settings (tabbed Router Pool + Security) and link to the Automation Hub; persist Argon2id-hashed admin passwords in SQLite with UI password change, SSE/session invalidation, bootstrap/reset precedence over `DASHBOARD_PASSWORD`, and Bearer-authenticated `/api/webhooks/inbound/{rule_id}` enforcement even under `AUTH_DISABLED=true`.
- `router-multipath-connector`: Move Router Multi-Path Pool and Inbound SMS Wakeup Webhook management into the Settings → Router Pool tab, and provide injection-safe, secret-safe router-side HTTP request execution (`on_router_request_*`) over the active SSH connection.

## Impact

- **Backend (`dashboard/internal/`)**:
  - `db`: Verify master-key canary before v2 migration; add schema v2 tables/columns (`outbound_webhooks`, `inbound_webhooks`, extended `automation_rules` trigger/schedule metadata, generalized `automation_audit_logs`, and automatic one-time migration of existing `credentials` webhook rows into `outbound_webhooks`).
  - `auth`, `config`, `events`, & `redact`: Persist Argon2id admin password hash and `session_epoch` in `app_meta`, add `PUT /api/auth/password` on `protectedMux`, add `Broker.DisconnectAll()` for immediate SSE revocation, support `RESET_DASHBOARD_PASSWORD=true`, defer fail-closed empty-password checks until DB inspection, and extend log redaction keys/registration.
  - `webhooks`: New package managing encrypted Outbound and Inbound Webhook stores, `Test`, authenticated `/api/automation/webhooks/{outbound,inbound}` CRUD handlers, and the root-mounted `/api/webhooks/inbound/{rule_id}` receiver.
  - `credentials`: Remove `webhook` CRUD/testing paths from `/api/credentials` once `rules` switches to `internal/webhooks`; keep SSH credentials, TOFU pinning, duplication, and reference tracking.
  - `rules` & `rules/dsl`: Add `github.com/robfig/cron/v3` extended Cron scheduler, context-aware parser/validator (with infix `not in`/`not matches`), cellular availability & active HTTP probe fields (`on_router_request_*` / `on_device_request_*`), 3-valued two-phase deferred evaluator, and updated dry-run / audit / overview endpoints.
  - `router` & `cellular`: Add stdin-piped `curl -K -` router HTTP probe helper on `Connector`, and update `ParseESIMResponse` in `internal/cellular/esim.go` to return an explicit error on non-zero `err_code` or missing/unreadable `PROFILE_INFO` (confirmed live on GL-E5800 `4.10.4` Physical mode; Slot 2 eSIM mode precedence and slot/eSIM/registration/data availability evaluation live inside the rule evaluator without modifying shared collector display fields).
- **Frontend (`dashboard/web/src/`)**:
  - Update `Layout.tsx` and `App.tsx` routing for `/automation` (`overview`, `rules`, `webhooks`, `audit`), `/credentials` (SSH-only), and `/settings` (`router`, `security`).
  - Build Automation Overview page, Automation Webhooks page (Outbound + Inbound), standalone Audit Log page, Settings page (Router Pool tab + Security password change tab), and upgrade `RuleEditor` / `ExpressionEditor` / `lib/rules.ts` (trigger vs. schedule mode, extended Cron presets, context-filtered fields, cellular availability + active HTTP probe rows, unified single "Add Action" picker, and updated Dry-Run modal).
- **Dependencies**: Add `github.com/robfig/cron/v3` to `dashboard/go.mod`; `golang.org/x/crypto/argon2` is already available via `golang.org/x/crypto`.

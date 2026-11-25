# sms-automation-engine Specification

## Purpose

Evaluates newly received SMS messages against ordered Cloudflare `wirefilter`-style expressions authored via a bidirectional visual/raw rule editor and executes templated SMS, data SIM switch, `stdin`-driven three-target Shell, and context-escaped multi-channel Webhook actions.

## Requirements

### Requirement: Authoritative Cloudflare Wirefilter-Style Rule Expression Engine
The system SHALL evaluate incoming SMS contexts in a single authoritative RE2-backed engine exposing `sms.body` (`String`), `sms.sender` (`String`), `sms.sender.toa` (`String`), `sms.slot` (`Int`), `sms.sim_name` (`String`), `sms.length` (`Int`), `cellular.active_slot` (`Int`), `cellular.failover_enabled` (`Bool`), and `cellular.rat` (`String`), supporting comparison operators (`eq`/`==`, `ne`/`!=`, `lt`/`<`, `le`/`<=`, `gt`/`>`, `ge`/`>=`), string/regex predicates (`contains`, `starts_with`, `ends_with` in both function and infix forms, and linear-time RE2 `matches` supporting `"..."` and `r#"..."#` raw strings), set membership (`in {...}`), bare `Bool` fields, boolean logic (`not`/`!`, `and`/`&&`, `or`/`||`, parentheses `(...)`), and functions (`lower()`, `upper()`, `len()`).

#### Scenario: Compound expression with raw regex and cellular state matches incoming SMS
- **WHEN** an incoming SMS on `Slot 1` has `sms.body = "您的流量已用尽，暂停上网服务"` while `cellular.active_slot = 1`, and a rule expression is `(sms.slot eq 1 and cellular.active_slot eq 1) and sms.body matches r#"流量.*?(用尽|暂停)"#`
- **THEN** the rule engine evaluates the expression to `true` in linear time and binds regex capture group `1` (`"用尽"`) from the satisfied non-negated `matches` predicate for downstream action templates

#### Scenario: Invalid field type or non-RE2 regex rejected at validation time
- **WHEN** the user attempts to save an expression with a type mismatch (`sms.slot contains "1"`) or an invalid RE2 regular expression
- **THEN** the system rejects the rule with a diagnostic identifying the error and character span

### Requirement: Bidirectional Visual Expression Builder and Raw Expression Editor
The system SHALL provide a Cloudflare-style rule condition editor featuring both a DNF Visual Expression Builder (`OR` groups of `AND` rows with field, operator, and value controls plus a live expression preview) and a Raw Expression Editor backed by the authoritative parser; switching from the Visual Builder to the Raw Expression Editor SHALL preserve the exact expression, switching from the Raw Expression Editor back to the Visual Builder SHALL succeed whenever the parsed AST conforms to DNF (`OR` of `AND` leaf predicates including comparisons, bare or negated `Bool` fields, and `starts_with`/`ends_with` function calls normalized to infix form), and non-DNF nested expressions SHALL remain editable in the Raw Expression Editor without data loss.

#### Scenario: Round-trip DNF expression between Visual Builder and Raw Expression Editor
- **WHEN** the user edits `(sms.slot eq 1 and sms.body contains "OTP") or (sms.sender in {"10086" "CMHK"} and not cellular.failover_enabled)` in the Raw Expression Editor and clicks `Use expression builder`
- **THEN** the UI switches back to the Visual Expression Builder displaying two `OR` groups with the exact `AND` rows and values intact

#### Scenario: Deeply nested non-DNF expression stays safely in Raw Expression Editor
- **WHEN** the user writes `sms.slot eq 1 and not (sms.sender eq "A" and (sms.body contains "X" or sms.body contains "Y"))` in the Raw Expression Editor
- **THEN** the system validates and saves the rule AST accurately while informing the user that the Visual Builder requires DNF structure unless simplified

### Requirement: Dry-Run Rule Simulator and Fresh-Arrival Live Evaluation
The system SHALL provide a non-mutating Dry-Run test bench allowing users to test an expression and action templates against any historical inbox SMS or custom sample input—returning overall match status, per-clause evaluation trace, extracted regex groups, and secret-safe action previews (displaying redacted `url_preview` and non-secret header names rather than decrypted webhook URLs or tokens) without firing external actions—and in live operation SHALL ensure a fresh cellular state snapshot (refreshed when missing, older than 5 seconds, or after a SIM switch) is loaded before evaluating enabled rules in priority order strictly once per newly arrived incoming SMS, skipping both initial onboarding spool backfill and post-outage backlog messages whose router-timezone `Received` timestamp exceeds a configurable maximum age (default 10 minutes), with per-rule `continue` vs. `stop` matching control.

#### Scenario: Dry-run test previews rule trace and redacts webhook URLs without executing actions
- **WHEN** the user runs a Dry-Run test of a rule containing `switch_sim`, `webhook` (referencing a credential with an encrypted token-bearing URL), and `exec_shell` actions against a sample multi-line SMS
- **THEN** the system displays clause-by-clause truth results, rendered/escaped body payloads, and only the redacted `url_preview` without exposing the plaintext webhook URL or executing SIM switches, SMS sends, webhooks, or shell commands

#### Scenario: Initial spool backfill and stale downtime backlog do not trigger automation actions
- **WHEN** the dashboard performs initial onboarding sync against pre-existing spool files, or reconnects after an extended outage and ingests SMS messages whose `Received` timestamp exceeds the configured maximum automation age
- **THEN** those messages are stored in SMS history without executing automation rule actions (recording stale skips when applicable)

### Requirement: Multi-Action Workflows for Templated SMS and SIM Switching with Loop Guard
The system SHALL allow each rule to execute one or more ordered actions sequentially—continuing and recording individual failures if an action errors—including `send_sms` (recipient configurable as a validated dialable number or `{{sms.sender}}` rejecting non-numeric senders as `invalid_recipient`, slot selectable as `slot_1`, `slot_2`, `same_as_incoming`, or `active_data_slot`, and template interpolating `{{sms.*}}` and `{{regex.1}}`..`{{regex.9}}`) and `switch_sim` (`slot_1`, `slot_2`, or `other_slot` with optional `slot_priority` pinning, skipping unregistered target slots as `skipped_target_unregistered`), SHALL enforce a configurable per-rule sliding-window trigger rate limit (default 5 triggers per 300 seconds), and SHALL unconditionally block automated `send_sms` when the normalized destination matches any known non-empty router SIM `MSISDN` (displaying a warning badge on `send_sms` rule configuration when router SIM `MSISDN` is empty/unknown).

#### Scenario: Automated SMS rate-limit and self-MSISDN loop suppression
- **WHEN** an incoming SMS matches a rule with `send_sms` whose destination matches a known router SIM `MSISDN`, or bursts of matching messages exceed the rule's sliding-window trigger limit
- **THEN** the self-addressed `send_sms` or excess rule trigger is blocked without queueing an outbound SMS and recorded as `blocked_self_msisdn` or `rate_limited` in the audit log

### Requirement: Three-Target `stdin`-Driven Injection-Safe Custom Shell Action
The system SHALL provide an `exec_shell` action supporting three selectable execution targets—**`router` (Mudi 7 router via active multi-path SSH using that active credential's `shell`, selected by default)**, **`container` (local Docker container with selectable `sh` or `bash` and a sanitized environment excluding application secrets)**, and **`external_ssh` (referencing a selected `ssh` credential from the Credential Vault)**—and SHALL NEVER pass user scripts or SMS-derived text inside an SSH `-c` command string; for SSH targets, the runner SHALL invoke only the bare target interpreter (`sh -s`, `bash -s`, `zsh -s`, or `fish`) and stream a dialect-escaped environment prologue (`SMS_ID`, `SMS_SLOT`, `SMS_SIM_NAME`, `SMS_SENDER`, `SMS_SENDER_TOA`, `SMS_BODY`, `SMS_TIMESTAMP`, `SMS_MATCH_0`..`SMS_MATCH_9`, `CELLULAR_ACTIVE_SLOT`, and `SMS_EVENT_JSON`) plus the `/dev/null`-stdin-isolated user script over `stdin`, subject to a configurable timeout and output cap.

#### Scenario: Default router target preserves sender spaces, script quotes, and blocks command substitution over SSH
- **WHEN** a user creates an `exec_shell` action (defaulting to `router`) with script `logger -t mudi-auto "$SMS_SENDER"` and an incoming SMS from `#CMHK Alert` has body `$(reboot) ' " \`
- **THEN** over the SSH `exec` boundary `$SMS_SENDER` resolves as the single argument `#CMHK Alert`, `$SMS_BODY` contains the exact literal characters `$(reboot) ' " \`, and `reboot` is NOT executed even when the remote login shell differs from the credential's configured `shell`

#### Scenario: External SSH host with fish shell receives properly escaped environment variables over SSH
- **WHEN** an `exec_shell` action targets an `external_ssh` credential configured with `shell = "fish"` on an account whose login shell is POSIX `sh` (or `fish`) and an incoming SMS contains backslashes `\`, `$(id)`, and single quotes `'`
- **THEN** the SSH session invokes bare `fish` and streams `fish`-escaped `set -gx SMS_*` assignments on `stdin` so `$SMS_BODY` resolves to the exact literal SMS payload without syntax error or command execution

### Requirement: Context-Escaped Multi-Channel Webhook Action and Structured Execution Audit Log
The system SHALL provide a `webhook` action capable of selecting one or multiple `webhook` credentials from the Credential Vault for concurrent HTTP delivery—resolving `{{secret.token}}` raw while applying URL path-segment escaping (`%20` for spaces) to `{{sms.*}}`/`{{regex.*}}` placeholders before `?`, URL query-parameter escaping to `{{sms.*}}`/`{{regex.*}}` placeholders after `?`, and JSON string escaping inside JSON body templates (or using a structured default JSON body when `body_template` is omitted)—and SHALL persist a structured, non-content execution audit log entry for every triggered rule and action (recording timestamp, triggering SMS ID reference, matched rule, per-action status, duration, exit code or HTTP status code, captured `stdout`/`stderr` byte counts, and enumerated error reason without persisting raw command output or SMS/secret text).

#### Scenario: Multi-line SMS with spaces and quotes dispatches valid path/query URLs and JSON concurrently and logs structured outcomes
- **WHEN** an incoming multi-line SMS from `#CMHK Alert` containing spaces, double quotes `"`, and backslashes `\` matches a rule referencing a path-parameterized `"Bark"` `webhook`, a JSON-templated `"Telegram"` `webhook`, and an `exec_shell` script printing `$SMS_EVENT_JSON`
- **THEN** the engine path-escapes `#CMHK Alert` as `%23CMHK%20Alert` in the URL path, renders syntactically valid JSON-escaped payloads, dispatches HTTP requests concurrently to both encrypted webhook URLs, and records structured per-action outcomes (status, duration, status/exit codes, and output byte counts) in the audit log without persisting raw `$SMS_EVENT_JSON` or SMS body text

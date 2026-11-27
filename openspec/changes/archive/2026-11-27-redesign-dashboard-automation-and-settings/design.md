# Design

## Context

See `proposal.md` for motivation and scope, and `specs/*/spec.md` for normative behavior contracts.

The current `dashboard/` codebase is a single Go (`1.24+`) binary embedding a React 19 + TypeScript + Vite + Tailwind CSS v4 SPA backed by pure-Go SQLite (`modernc.org/sqlite` in WAL mode) and an `AES-256-GCM` `crypto.Vault`. Specifically:
- `internal/credentials` currently stores both `ssh` and `webhook` credentials in `credentials`, with `CredentialsPage.tsx` presenting both on `/credentials`.
- `internal/rules` and `internal/rules/dsl` evaluate inbound SMS messages only against a static 9-field schema (`sms.*` + 3 `cellular.*` fields), `POST /api/rules/parse` and `dsl.FromDNF` / `rules.Store.scanRule` take no rule context, `store.go:217` / `engine.go:657` / `RulesPage.tsx:361` / `RuleEditor.tsx:579` coerce `rate_limit_count <= 0` to `5`, `RulesPage.tsx` fetches webhooks from `/api/credentials` and embeds the audit log, and `RuleEditor.tsx` renders four separate add-action buttons with SMS-only defaults (`{{sms.sender}}` / `same_as_incoming`).
- `internal/auth` validates logins against plaintext `DASHBOARD_PASSWORD` in memory (`config.Load()` fails fast if unset), mounts all `/api/auth/*` handlers on the unprotected `root` mux, and `events.Broker` has no disconnect hook for revoking live SSE streams.
- `internal/db/db.go` currently runs `migrate()` before `verifyOrInitCanary()`.
- `Layout.tsx` exposes `/router` as a top-level **Router Pool** navigation item.
- On the target GL.iNet GL-E5800 (Mudi 7, verified live via read-only probes on firmware `4.10.4` / OpenWrt `23.05.4` `sdx75/generic`, Dropbear SSH): `/usr/bin/curl` is `8.7.1 OpenSSL/3.0.14` (without zlib) and `/usr/bin/timeout` exists; `ubus call cellular.sim status` returns `status = 7` for registered SIMs and `cellular.cm cm_get_status` returns `7` (active) / `8` (standby); `get_slot_failover_config` returns both `esim2_enable` and `slot_type` entries; `network.interface.modem_cpu` (`rmnet_data0`, `ipv4-address` / `ipv6-address` arrays) is the sole cellular L3 `network.interface.*`; and `gl-session` `modem.get_profile_info` returns `{"result":{"err_code":20002057,"err_msg":"Curl request failed"}}` (no `profile_list`) while Slot 2 is in Physical SIM mode.

## Goals / Non-Goals

**Goals:**
- Provide a clean, modular backend/frontend separation for Automation Hub (Overview, Rules, Webhooks, Audit Log), SSH-only Credential Vault, and tabbed Settings (Router Pool + Security).
- Maintain a single authoritative Go DSL parser/validator/evaluator that enforces context-scoped fields, infix and prefix negation, Outbound Webhook `rule_id` resolution, cellular availability predicates, and deferred active HTTP probe evaluation with zero browser/server drift.
- Guarantee zero secret leakage, zero shell/config injection, and consistent redirect/header/body behavior across Outbound Webhooks, Inbound Webhooks, router-side `on_router_request_*` vs. local `on_device_request_*` HTTP probes, and administrator password management (including SSE stream revocation).
- Upgrade existing `/data/mudi7.db` SQLite state safely on startup (canary verified first, existing SSH credentials, router endpoints, SMS history, and `SMS_MATCH_0..9`-using rules preserved).

**Non-Goals:**
- Preserving legacy API compatibility paths (`/api/credentials` accepting `type = "webhook"`, or duplicate `/router` / `/rules` nav entries).
- Allowing unauthenticated inbound automation webhooks or exposing `Authorization`, `Proxy-Authorization`, or `Cookie` headers to rule expressions, templates, or shell environments.
- Building a custom cron parser from scratch when `github.com/robfig/cron/v3` solves extended cron reliably with zero transitive dependencies.

## Decisions

### 1. Canary-First SQLite Schema v2 & Non-Destructive In-Place Upgrade (`internal/db/`)

- **Canary Ordering**: In `db.Open`, ensure `app_meta` exists (`CREATE TABLE IF NOT EXISTS app_meta ...`) and call `verifyOrInitCanary(sqlDB, vault)` **before** running v2 schema/data migrations so a mismatched `APP_SECRET_KEY` exits immediately without mutating existing v1 tables or bumping `PRAGMA user_version`.
- **Schema v2 Migration** (tracked via `PRAGMA user_version`: `0`/`1` → `2` inside a single SQLite transaction):
  - Create `outbound_webhooks` (`id`, `name UNIQUE`, `rule_id UNIQUE`, `config_json`, `secret_ciphertext`, `secret_meta_json`, `created_at`, `updated_at`).
  - Create `inbound_webhooks` (`id`, `name UNIQUE`, `rule_id UNIQUE`, `enabled`, `secret_ciphertext`, `last_triggered_at`, `created_at`, `updated_at`).
  - Migrate existing `credentials` rows with `type = 'webhook'` into `outbound_webhooks`, preserving exact `id`, `name`, `config_json`, `secret_ciphertext`, and `secret_meta_json` so existing `automation_rules.actions_json` `webhook_ids` remain valid. Backfill a guaranteed-valid unique `rule_id` (`^[a-z0-9](?:[a-z0-9_]*[a-z0-9])?$`, `1 <= len <= 64`) deterministically:
    1. Lowercase `name`, replace any run of non-`[a-z0-9]` characters with `_`, and trim leading/trailing `_`.
    2. Compute `shortID` from lowercase `[a-z0-9]` characters of `id` (first 8 chars, fallback `"0"`). If step 1 is empty, set base to `"webhook_" + shortID`.
    3. Truncate base to `<= 64` characters and trim any trailing `_`; if empty after trimming, use `"webhook_" + shortID`.
    4. If candidate collides in `outbound_webhooks`, try `suffix = fmt.Sprintf("_%d", n)` (`n = 2, 3, ...`) with `prefix = strings.TrimRight(truncate(base, 64-len(suffix)), "_")` (fallback `"w"` if empty) so `prefix + suffix` always satisfies `1 <= len <= 64` and `reRuleID`.
  - Delete migrated `type = 'webhook'` rows from `credentials` while leaving the `credentials` table structure intact (avoiding SQLite foreign-key rebuild hazards with `router_endpoints.credential_id REFERENCES credentials(id)`); `internal/credentials` enforces `type = 'ssh'` exclusively.
  - Extend `automation_rules` via `ALTER TABLE ADD COLUMN`:
    - `kind TEXT NOT NULL DEFAULT 'trigger'` (`'trigger'` | `'schedule'`)
    - `trigger_source TEXT NOT NULL DEFAULT 'inbound_sms'` (`'inbound_sms'` | `'inbound_webhook'` | `''`)
    - `inbound_webhook_id TEXT NOT NULL DEFAULT ''`
    - `schedule_preset TEXT NOT NULL DEFAULT ''` (`'daily'` | `'hourly'` | `'every_10m'` | `'every_minute'` | `'custom'` | `''`)
    - `cron_expression TEXT NOT NULL DEFAULT ''`
  - Extend `automation_audit_logs` via `ALTER TABLE ADD COLUMN`:
    - `execution_id TEXT NOT NULL DEFAULT ''` (UUID shared by all action rows belonging to one rule execution so Overview counts mixed-result multi-action runs as a single execution)
    - `trigger_type TEXT NOT NULL DEFAULT 'inbound_sms'` (`'inbound_sms'` | `'inbound_webhook'` | `'schedule'` | `'manual_control'`)
    - `trigger_ref TEXT NOT NULL DEFAULT ''` (SMS ID, `<webhook_rule_id>:<event_id>`, RFC3339 fire timestamp, or `''`)
    - Backfill existing rows using structural fields (not name alone, so a user SMS rule named `"manual_control"` is not misclassified) while grouping historical multi-action rows belonging to the same `(rule_id, sms_id)` execution under one deterministic `execution_id` and keeping standalone rows distinct:
      ```sql
      UPDATE automation_audit_logs
      SET execution_id = CASE
            WHEN sms_id != '' AND rule_id != '' AND action_index >= 0 THEN 'legacy:' || rule_id || ':' || sms_id
            ELSE id
          END,
          trigger_type = CASE
            WHEN rule_name = 'manual_control' AND rule_id = '' AND sms_id = '' THEN 'manual_control'
            ELSE 'inbound_sms'
          END,
          trigger_ref = sms_id
      WHERE execution_id = '';
      ```
    - Add index `idx_audit_trigger_type_created ON automation_audit_logs(trigger_type, created_at DESC)`.
    - Non-SMS rows keep `sms_id = ''` (satisfying `NOT NULL`); non-action skip/limit entries (`skipped_overlap`, `rate_limited`, `rule_evaluation`) record `action_index = -1` with `action_type = 'schedule' | 'rate_limit' | 'rule_evaluation'`. Update `main.go` (`manual_control`) and `engine.go` (`stale_cutoff`) to populate `ExecutionID`, `TriggerType`, and `TriggerRef`.
- **Alternative Considered**: Keeping Outbound Webhooks inside `credentials`. Rejected because Outbound Webhooks belong under Automation alongside Inbound Webhooks with distinct AST-based expression reference protection.

### 2. Dedicated Automation Webhooks Package & Reference Checking (`internal/webhooks/`)

- **Choice**: Create `internal/webhooks/` owning Outbound and Inbound Webhook storage, encryption, `Test`, and authenticated CRUD handlers (`/api/automation/webhooks/outbound`, `/api/automation/webhooks/inbound`), plus the external receiver `/api/webhooks/inbound/{rule_id}` mounted on the root mux in `internal/server/server.go`.
- **Rule ID Validation**: Both Outbound and Inbound Webhooks validate `rule_id` against `^[a-z0-9](?:[a-z0-9_]*[a-z0-9])?$` (`1 <= len <= 64`) in independent uniqueness namespaces.
- **Outbound Webhook API Contract**:
  - `GET /api/automation/webhooks/outbound` → `{"webhooks": OutboundWebhookView[]}`
  - `POST /api/automation/webhooks/outbound` → accepts `OutboundSaveRequest` (`name`, `rule_id`, optional `source_webhook_id` for server-side secret-preserving **Duplicate**, `config`, `secrets` using `inherit`/`replace`/`clear`).
  - `PUT /api/automation/webhooks/outbound/{id}` → updates with `inherit`/`replace`/`clear` secret semantics.
  - `DELETE /api/automation/webhooks/outbound/{id}`, `POST /api/automation/webhooks/outbound/{id}/test`.
  - Registers all decrypted URLs, tokens, Basic passwords, and secret headers with `redact.Redactor` on startup, create, and update, and scrubs all `Test` error diagnostics.
- **Inbound Webhook API Contract**:
  - `GET /api/automation/webhooks/inbound` → `{"webhooks": InboundWebhookView[]}` (`id`, `name`, `rule_id`, `enabled`, `has_token`, `endpoint_path`, `used_by`, `last_triggered_at`, `created_at`, `updated_at` — omits plaintext Bearer token from list responses).
  - `POST /api/automation/webhooks/inbound` → creates Inbound Webhook (`name`, `rule_id`, `enabled`), returning the created view plus initial `token` once.
  - `PUT /api/automation/webhooks/inbound/{id}` → updates `name`, `rule_id`, `enabled`.
  - `GET /api/automation/webhooks/inbound/{id}/token` → explicit authenticated reveal endpoint returning `{"token": "..."}` when the administrator clicks Reveal/Copy in UI (keeping normal list responses token-free).
  - `POST /api/automation/webhooks/inbound/{id}/rotate` → rotates 32-byte hex Bearer token and returns `{"token": "..."}`.
  - `DELETE /api/automation/webhooks/inbound/{id}`.
- **Zero Circular Imports via Callback Injection**:
  - Inject `RefLookup` (from `rules.Store`) and `SetOnInboundTrigger(fn func(ctx context.Context, ev InboundWebhookEvent))` (from `rules.Engine`) into `webhooks.Service` at `main.go` wiring time so `internal/webhooks` never imports `internal/rules`:
  - Outbound `DELETE`: returns `409 Conflict` if referenced by ANY rule's `actions_json` (`webhook_ids`) OR expression AST (`dsl.ReferencedOutboundRuleIDs(ast)`).
  - Outbound `PUT` changing `rule_id`: returns `409 Conflict` ONLY if referenced by one or more rule expression ASTs (`dsl.ReferencedOutboundRuleIDs(ast)`); renaming `rule_id` succeeds when referenced only by UUID-based `webhook` actions.
  - Inbound `DELETE`: returns `409 Conflict` if referenced by any rule's `inbound_webhook_id`. Renaming an Inbound Webhook's `rule_id` is permitted (bindings use immutable `inbound_webhook_id`; UI warns that external callers must switch to the new endpoint path).
- **Inbound Webhook External Receiver (`/api/webhooks/inbound/{rule_id}`)**:
  - Mounted directly on root mux (bypassing browser cookies and JSON `Content-Type` gate); accepts `GET`, `POST`, `PUT`, `PATCH`, `DELETE` and returns `405 Method Not Allowed` for other methods.
  - Always enforces constant-time `Authorization: Bearer <token>` authentication even when `AUTH_DISABLED=true` (comparing against a 64-byte dummy token when `rule_id` is absent so missing and wrong tokens both return `401 Unauthorized` uniformly). Returns `403 Forbidden` only after valid auth when `enabled == false`.
  - Registers every decrypted Inbound Webhook Bearer token with `redact.Redactor` on startup, create, and rotate.
  - Enforces an `8 KiB` raw query-string cap (`414 Request-URI Too Long` if `len(r.URL.RawQuery) > 8192`), a `64 KiB` request body cap (`http.MaxBytesReader`, returning `413 Request Entity Too Large` if exceeded), Go's native `http.Server.MaxHeaderBytes = 64 << 10` ceiling (adding `4 KiB` of HTTP/1 request-line/framing allowance on fresh connections [`> 68 KiB`], plus up to `4 KiB` idle keep-alive `bufio.Reader.Peek(4)` pre-buffering on reused connections [`> 72 KiB`], returning `431 Request Header Fields Too Large` when exceeded—verified on both `go1.24.13` and `go1.27.4`), and truncates normalized `content_type` to at most `512` bytes on ingress, strips `Authorization`, `Proxy-Authorization`, and `Cookie` headers, updates `last_triggered_at`, generates `event_id` (UUID), responds `202 Accepted` (`{"ok":true,"event_id":"..."}`), and dispatches the injected `onInboundTrigger` callback asynchronously on a goroutine scoped to the server shutdown context with a bounded `90s` timeout.

### 3. Context-Scoped Wirefilter DSL, Infix Negation & Three-Valued Deferred Evaluation (`internal/rules/dsl/`)

- **Context-Aware Parsing & DNF Propagation**:
  - Introduce `ParseContext{Kind, TriggerSource, OutboundRuleIDs, SkipOutboundIDLookup}` and functions `dsl.ParseForContext(expr, pctx)` and `dsl.FromDNFForContext(model, pctx)`.
  - `POST /api/rules/parse` accepts `{ "kind": "trigger"|"schedule", "trigger_source": "inbound_sms"|"inbound_webhook"|"", "expression": "...", "dnf": ... }`, resolves active `OutboundRuleIDs` from `webhooks.Service`, and routes BOTH the `dnf` branch (`FromDNFForContext`) and the `expression` branch (`ParseForContext`) through `ParseContext`.
  - `rules.Store.scanRule` computes `Rule.IsDNF` via `dsl.ParseForContext(rule.Expression, ParseContext{Kind: rule.Kind, TriggerSource: rule.TriggerSource, SkipOutboundIDLookup: true})` so `GET /api/rules` classifies `inbound_webhook`, `schedule`, and active-probe rules accurately without DB lock recursion.
  - `rules.Handler` validates `exec_shell` (`external_ssh`) credentials via `credentials.Service` (SSH only), `webhook` action `webhook_ids` via `webhooks.Service.GetOutbound`, and `rule.InboundWebhookID` (when non-empty) via `webhooks.Service.GetInbound`.
- **Field & Grammar Rules**:
  - `sms.*` → allowed only in `trigger` + `inbound_sms`.
  - `webhook.rule_id`, `webhook.name`, `webhook.method`, `webhook.body`, `webhook.query`, `webhook.content_type`, `webhook.query.<param>` (`[a-zA-Z0-9_]+`), `webhook.header.<name>` (`[a-zA-Z0-9_]+`, lowercased before denylist check rejecting `authorization`, `proxy_authorization`, `cookie`, and matching incoming headers case-insensitively with `_` ↔ `-`) → allowed only in `trigger` + `inbound_webhook`.
  - `cellular.*` (existing 3 fields + 7 new availability booleans) and `on_router_request_{status,body}.<rule_id>` / `on_device_request_{status,body}.<rule_id>` → allowed in all rule modes; `<rule_id>` validated against `reRuleID` and `OutboundRuleIDs` (unless `SkipOutboundIDLookup`).
  - **Infix Negation Grammar**: Extend `parseComparison()` in `parser.go` to accept `TokNot` followed by `TokIn` (`field not in {...}`) or `TokMatches` (`field not matches r#"..."#`), producing `&NotNode{Inner: &InNode{...}}` / `&NotNode{Inner: &CompareNode{Op: "matches", ...}}` identical to prefix `not (field in {...})` / `not (field matches ...)` so both spellings validate and round-trip losslessly through `ToDNF`/`FromDNF`.
  - **Operator Constraints**: `on_*_request_status.<rule_id>` supports all 8 `Int` comparison/set operators (`eq`, `ne`, `gt`, `lt`, `ge`, `le`, `in`, and `not in` via infix or prefix `not`). `on_*_request_body.<rule_id>` allows ONLY RE2 `matches` (and `not matches` via infix or prefix `not`), rejecting non-regex operators and string transforms (`lower`, `upper`, `len`).
  - **Unconditional `true` DNF**: Add `MatchAll bool` to `DNFModel` across all rule modes (`inbound_sms`, `inbound_webhook`, `schedule`). `ToDNF` maps bare `LiteralNode{true}` to `DNFModel{MatchAll: true}` and `FromDNF` emits `"true"`.
- **Two-Phase Three-Valued Deferred Evaluation**:
  - **Phase 1 (Passive pass)**: Evaluate the AST in Kleene 3-valued logic (`triTrue`, `triFalse`, `triUnknown`). Every active-probe predicate yields `triUnknown` without invoking any HTTP probe. Evaluate both sides of `and`/`or` passively so:
    - `triFalse and triUnknown` → `triFalse` (0 probes)
    - `triTrue or triUnknown` → `triTrue` (0 probes)
    - `triTrue and triUnknown` → `triUnknown` (proceeds to Phase 2)
    - `triFalse or triUnknown` → `triUnknown` (proceeds to Phase 2, e.g., `sms.slot eq 1 or on_device_request_status.health eq 200` on Slot 2 evaluates the second `OR` disjunct to preserve boolean `OR` semantics)
  - **Phase 2 (Active pass, only when Phase 1 yields `triUnknown`)**: Evaluate remaining `triUnknown` subtrees using a `ProbeExecutor` memoized per `(executor, webhook_rule_id)` within the evaluation, short-circuiting as soon as the expression resolves. Unexecuted active-probe clauses are annotated `skipped: true` in Dry-Run traces.
  - **Branch-Accurate Capture Binding**: Propagate regex captures upward from subtrees that evaluate to `triTrue` (taking the first satisfied non-negated `matches` along the winning truth path) so a `matches` inside a falsified `and` branch never shadows captures from a satisfied `or` branch.

### 4. Unified Secret-Safe Active HTTP Probe Execution (`on_router_request_*` vs. `on_device_request_*`)

- **Shared Request, Header & Redirect Semantics**:
  - Both executors render `url` (`{{secret.token}}` raw; event placeholders path/query escaped), non-secret headers, secret headers, and auth headers identically.
  - **Request Body & Framing**: `GET` probes send no body. For `POST`/`PUT` probes: if `body_template` is non-empty, render it with passive event values (unbound `{{regex.*}}` and cross-context placeholders resolve to `""`); if `body_template` is empty, send an empty body `""` (NEVER sending default SMS/event JSON during condition probes) with explicit `Content-Length: 0` framing (`data-raw = ""` in curl config to match Go's `http.Client`). Insert default `Content-Type: application/json` on non-`GET` requests only when neither `Headers` nor `SecretHeaders` already contains a header matching `strings.EqualFold(k, "Content-Type")`.
  - **Redirects & Compression Parity**:
    - Disable automatic redirect following on BOTH executors (`CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }` on Go `http.Client`; no `-L`/`location` on curl) so captive-portal `302` responses are matched directly, secret headers never leak to redirect targets, and Device vs. Router match 100% identically.
    - Disable implicit `Accept-Encoding: gzip` negotiation on BOTH executors (`Transport.DisableCompression = true` on Go `http.Client`; no `--compressed` on router `curl`, avoiding any OpenWrt `libcurl`/zlib dependency). If a server responds with `Content-Encoding: gzip` (case-insensitive single token—whether unconditionally or when the user explicitly configured `Accept-Encoding: gzip`), BOTH executors pass their raw body stream through the exact same shared Go helper (`readProbeBody`): peek 1 byte (returning `""` on empty `204`/`304`), wrap the raw stream in a counting `64 KiB` raw wire `LimitReader` feeding `compress/gzip.NewReader`, and read up to `64 KiB` of decoded bytes. Distinguish valid low-compression raw-cap truncation from corrupt gzip explicitly: cap-reached holds when `len(decoded) == 64*1024` OR `(rawBytesRead == 64*1024 && errors.Is(err, io.ErrUnexpectedEOF))` (triggering early close and returning the decoded prefix), whereas genuine corrupt gzip (`flate.CorruptInputError`, `gzip.ErrHeader`, `gzip.ErrChecksum`, or `io.ErrUnexpectedEOF` with `rawBytesRead < 64*1024`) or a mid-stream timeout before cap/EOF returns `{0, ""}` identically on both executors.
  - **Timeout, Cumulative Header Cap & Independent Body Cap Parity (`on_device_request_*` and `on_router_request_*`)**:
    - Both executors enforce a `10s` HTTP timeout, an identical **cumulative `64 KiB` response-header limit** across all leading non-`101` `1xx` provisional blocks plus the final response header block (`Transport.MaxResponseHeaderBytes = 64 << 10` on Go `1.24+` `http.Client` without a `Got1xxResponse` hook—verified against the deployed `golang:1.24-alpine` builder in Task 3.1—and an identical cumulative `64 KiB` counter in `Connector.RunHTTPProbe`'s forward header parser, returning `{StatusCode: 0, Body: ""}` on overflow such as `40 KiB` `103 Early Hints` + `40 KiB` final headers or `70 KiB` final headers), and an **independent `64 KiB` response-body capture limit**.
    - On `on_device_request_*`, `readProbeBody` MUST check for underlying stream/timeout errors when neither `EOF` nor the `64 KiB` cap was reached and return `{StatusCode: 0, Body: ""}`; once the cap or `EOF` is reached cleanly, close `resp.Body` immediately and return `{resp.StatusCode, body}`.
- **Single-Delivery Streaming Router Execution (`Connector.RunHTTPProbe`)**:
  - Implement a dedicated `Connector.RunHTTPProbe(ctx, req)` method in `dashboard/internal/router/connector.go` that acquires the active `mc` and opens ONE non-retried SSH `exec` session directly on `mc.client` (single-delivery like `RunCommandNoRetry`—never using `OpenShellSession` which launches `sh -s`, and never using `RunCommand` whose failover retry could double-deliver non-idempotent `POST`/`PUT` probes).
  - Wrap `/usr/bin/curl` in `/usr/bin/timeout 12` and pass a `15s` Go SSH context (`+3s` headroom above router `timeout`, `+5s` above curl `--max-time 10`) so a slow HTTP target exits cleanly on the router and NEVER trips `mc.forceClose()` teardown of the shared SSH connection:
    ```sh
    /usr/bin/timeout 12 /usr/bin/curl -s -i --max-time 10 -K -
    ```
    - Set `sess.Stderr = io.Discard` (so unexpected remote stderr output cannot stall SSH channel flow control).
    - **Caller-Side Deadline Independent of Peer SSH Read/Write Acknowledgement**: Because `x/crypto/ssh` `Session.Close()` and `Session.Signal()` synchronously write SSH packets (`channel.writePacket`) and do not wake a blocked `stdoutPipe.Read()` if the peer SSH transport silently blackholes packets or stalls writes, record `probeDeadline := time.Now().Add(15 * time.Second)`, derive `probeCtx, cancel := context.WithDeadline(ctx, probeDeadline)`, and run the `stdoutPipe` parse + `sess.Wait()` sequence in a worker goroutine (owning `defer mc.release()`) sending its outcome on a buffered channel `doneCh`, while the caller `select`s on `<-doneCh` vs. `<-probeCtx.Done()`. If a slow HTTP target times out while SSH is healthy, `/usr/bin/curl --max-time 10` (or `/usr/bin/timeout 12`) finishes cleanly and `doneCh` delivers `{0, ""}` before `15s`, keeping the shared SSH connection intact. If `<-probeCtx.Done()` fires, dispatch best-effort cancellation (`_ = sess.Signal(ssh.SIGTERM); _ = sess.Close()`) in a separate goroutine so a blocked SSH write can NEVER delay cleanup timers:
      - **Probe's own `15s` deadline (`errors.Is(probeCtx.Err(), context.DeadlineExceeded)` and `ctx.Err() == nil`)**: immediately `select` on `<-doneCh` vs. `<-time.After(500 * time.Millisecond)`. If the `500ms` grace timer expires, call `mc.forceClose()` (immediately unblocking BOTH the blocked reader goroutine and the blocked control-write goroutine so the worker exits and runs `defer mc.release()` with zero leaked goroutines) and `c.markEndpointUnhealthy(epID, probeCtx.Err())`, dispatch failover **asynchronously** in a background goroutine (when `!c.closed.Load()`, creating and owning its own `failCtx, failCancel := context.WithTimeout(context.Background(), c.cfg.DialTimeout); defer failCancel()` inside that goroutine—never canceled on `RunHTTPProbe` return—so a slow or stalled replacement dial never delays the caller past `15s + 500ms`), and return `{0, ""}` immediately.
      - **External parent cancellation (`ctx.Err() != nil`)**: leave `keepaliveLoop` completely untouched (never aborting unrelated in-flight SMS/cellular/shell commands on transient keepalive timeouts) and return `{0, ""}` immediately without force-closing a healthy shared SSH transport; simultaneously start a lightweight **probe-local watchdog goroutine** waiting for `remaining := max(time.Until(probeDeadline)+500*time.Millisecond, 500*time.Millisecond)` on `select { case <-doneCh: return; case <-timer.C: mc.forceClose() }`. On a healthy link, async `sess.Close()` / router `/usr/bin/timeout 12` finishes well before `probeDeadline + 500ms`, closing `doneCh` and exiting the watchdog without touching the healthy transport. If parent cancellation coincides with a blackholed SSH transport (even if another command has already retired `mc` so it is no longer `c.activeConn`), the probe-local watchdog force-closes that specific `mc` at `probeDeadline + 500ms`, unblocking both reader and cancel-write goroutines so `defer mc.release()` drops `refs` to `0`. Additionally, during connector shutdown (`connector.go:486-489` / `clearActiveConn` when `c.closed.Load()` is true), call `old.forceClose()` so shutdown immediately unblocks active-connection probes.
    - Stream curl config over `sess.Stdin`: `globoff`, `no-buffer` (disabling curl stdout block buffering so slow streams hitting the `64 KiB` body cap deliver bytes to Go immediately without waiting for buffer flush), `url = "..."`, `request = "..."`, `header = "..."` (including `Authorization: Basic ...` computed in Go and default `Content-Type: application/json` for non-GET unless overridden case-insensitively, rejecting CR/LF in header names/values), and `data-raw = "..."` for all non-`GET` requests (`data-raw = ""` when empty), all curl-config-escaped (`\\`, `\"`, `\t`, `\n`, `\r`). Zero secrets appear in `argv`, zero temp files are created on the router, and zero extra BusyBox utilities (`head -c`, subshells, or `%{stderr}`) are needed.
    - Read `sess.StdoutPipe()` in Go using a **forward single-pass HTTP header+body parser**:
      1. Loop strictly from the start of stdout over leading non-`101` `1xx` provisional response header blocks (`HTTP/\S+\s+1\d\d`, treating `101` as terminal matching Go `net/http`), enforcing a **cumulative `64 KiB` header limit** across all provisional blocks + the final response header block (ending at `\r\n\r\n`, fallback `\n\n`), and extract the `Content-Encoding` header from the final response header block. Never inspect body bytes for status lines (so a `500` response whose body contains `HTTP/1.1 200 OK` always reports `500`). If cumulative headers exceed `64 KiB` or lack a valid `HTTP/\S+\s+(\d{3})` status line, close `sess` immediately and return `{0, ""}`.
      2. Feed the remaining stdout body stream into the shared `readProbeBody` helper (`64 KiB` raw / `64 KiB` decoded cap independently of header size, handling `Content-Encoding: gzip` identically to `on_device_request_*`).
      3. **Early Stop on Cap Reached**: The instant `readProbeBody` reaches the `64 KiB` decoded or raw wire cap, stop reading, signal `sess.Signal(ssh.SIGTERM)` + `sess.Close()` (closing ONLY the probe SSH session channel—never `mc.forceClose()`—so remote `curl` receives `SIGPIPE` and cancels the upstream transfer early, bounding Go-side SSH stdout capture to `<= 64 KiB` cumulative headers + `<= 64 KiB` raw body), release `mc` cleanly, and return `{StatusCode: status, Body: body}`.
      4. **Clean EOF / Timeout Parity (Before Cap Reached)**: If `readProbeBody` hits `EOF` before the cap (and without gzip decode error), wait for `sess.Wait()` (within the `15s` SSH context) and return `{StatusCode: status, Body: body}` **if and only if** `waitErr == nil && status > 0` (`curl` exited `0`); otherwise (exit `28` timeout, corrupt gzip, connection/TLS error, or router disconnect) return `{StatusCode: 0, Body: ""}`.
- **Alternative Considered**: Piping through BusyBox `head -c 131072` with a stderr exit marker, or draining unbounded responses to EOF. Rejected because `head -c` adds an unverified BusyBox flag dependency and couples header size into the body budget (causing divergence on 70 KiB headers); Go-side streaming over `sess.StdoutPipe()` removes `head -c`, subshells, and sentinels altogether, enforces identical `64 KiB` header + independent `64 KiB` body budgets on both executors, and cancels large upstream transfers early via SSH channel close.

### 5. Cellular Availability Derivation & Selective Snapshot Policy

- **Derivation from `cellular.Snapshot`** (without altering shared `collector.go` display fields):
  - Determine Slot 2 eSIM mode cleanly inside the rule evaluator's cellular-availability helper with authoritative precedence:
    1. If `snap.Failover != nil` and `t, ok := snap.Failover.SlotType[2]; ok` → `t == 1` (authoritative over any stale `SIM_STATUS.type`).
    2. Else if `snap.Failover != nil` → `snap.Failover.ESim2Enable`.
    3. Else fallback to `sl.Type == 1`.
  - Fix `ParseESIMResponse` in `esim.go` to check BOTH `err_code != 0` (verified live on GL-E5800 `4.10.4` Physical mode returning `{"result":{"err_code":20002057,"err_msg":"Curl request failed"}}`) AND `profile_list == nil` (`*[]rawProfile` inside `*rawResult`) so missing/error/null `PROFILE_INFO` returns an explicit error instead of silently decoding as 0 profiles, while `err_code == 0` (or omitted) with an explicit `"profile_list": []` confirms zero installed profiles.
  - `cellular.slot1.sim_available`: Slot 1 has `ICCID != ""`.
  - `cellular.slot2.sim_available`: Slot 2 has `ICCID != ""` in Physical mode, or `snap.ESIM != nil && len(snap.ESIM.Profiles) > 0` in Built-In eSIM mode.
  - `cellular.esim.available`: `snap.ESIM != nil && len(snap.ESIM.Profiles) > 0` (excluding `seed_profile_list`). Whenever a rule evaluates `cellular.esim.available` or `cellular.slot2.sim_available` (with Slot 2 in eSIM mode), refresh eSIM inventory if missing or older than `30s`; if `RefreshESIM` fails or returns unreadable inventory (including Physical mode, confirmed live to return `err_code: 20002057`), **fail closed** with `esim_status_unavailable` instead of evaluating to `false`. Annotate `cellular.esim.available` in the rule editor UI (Task 6.3) with a clear tooltip noting that Slot 2 must be in Built-In eSIM mode to read eSIM inventory.
  - `cellular.slot1.registered` / `cellular.slot2.registered`: matching slot has `Registered == true` (`ICCID != "" && SIMStatus == 7`).
  - `cellular.slot1.data_available` / `cellular.slot2.data_available`: strictly `snap.CurrentSimSlot == slotNum && sl.CMStatus == 7 && snap.Network != nil && snap.Network.Up && (len(snap.Network.IPv4) > 0 || len(snap.Network.IPv6) > 0)` (preventing standby slots from inheriting the active slot's global `modem_cpu` IP addresses; confirmed live that `network.interface.modem_cpu` is the sole cellular L3 interface).
- **Selective Fail-Closed Cellular Requirement**:
  - Require a fresh cellular snapshot (failing closed with `cellular_snapshot_unavailable` and firing ZERO active HTTP probes when disconnected) if and only if:
    1. The rule's AST references any `cellular.*` field, OR
    2. Any action template (`send_sms`, `webhook` action's Outbound Webhook URL/`body_template`) OR any **referenced active-probe Outbound Webhook** URL/`body_template` (via `dsl.ReferencedOutboundRuleIDs(ast)`) references `{{cellular.*}}`, OR
    3. Any action is `switch_sim` or `send_sms` (preserving self-MSISDN loop safety and existing `rules_test.go:703-736`).
  - Rules with no cellular/SMS/SIM dependencies (e.g., local `on_device_request_*` or `inbound_webhook` watchdogs dispatching `webhook`, `container`, or `external_ssh` actions without `{{cellular.*}}`) proceed during router outages with zeroed cellular metadata (`CELLULAR_ACTIVE_SLOT=0`, `CELLULAR_RAT=""`, `cellular: {active_slot: 0, rat: ""}`).

### 6. Extended Cron Scheduler (`github.com/robfig/cron/v3`), Rate Limit Defaults & API Contracts

- **5-Field Extended Cron Parser & Minimum-Interval Validation (`>= 1m`)**:
  - Configure `cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow | cron.Descriptor)` (standard 5-field without seconds plus descriptors; 6-field expressions with seconds are rejected cleanly at parse time).
  - Presets: `daily` → `0 0 * * *`, `hourly` → `0 * * * *`, `every_10m` → `*/10 * * * *`, `every_minute` → `* * * * *`, `custom` → user 5-field expression or descriptor.
  - **Deterministic Validation** (independent of wall-clock time):
    1. Parse with the shared 5-field + descriptor parser; reject syntax errors and 6-field expressions.
    2. Check never-firing schedules: call `sched.Next(fixedRefUTC)` with `fixedRefUTC = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)` (a leap year so `0 0 29 2 *` is accepted within `robfig/cron`'s 5-year lookahead); if `IsZero()`, reject with `"cron expression never fires"`.
    3. Check `>= 1m` minimum firing interval across ALL schedules using exact concrete types:
       - `case cron.ConstantDelaySchedule` and `case *cron.ConstantDelaySchedule`: reject if `s.Delay < time.Minute` (Note: `cron.Every()` returns `cron.ConstantDelaySchedule` by value! Accepts `@every 1m`; rejects `@every 30s` / `@every 59s`).
       - `case *cron.SpecSchedule`: valid (every 5-field `SpecSchedule` fires only at second `0` of matching minutes, so consecutive activations are inherently `>= 1m` apart even across DST spring-forward transitions).
       - `default`: reject unrecognized `cron.Schedule` implementations defensively.
- **Mode-Aware Rate Limiting**:
  - Creation defaults: Triggered rules default `rate_limit_count` to `5` per `300s` when omitted/unset; Scheduled rules default `rate_limit_count` to `0` (**disabled**, relying on the cron schedule + overlap guard). Explicitly saving `rate_limit_count = 0` disables sliding-window rate limiting on **any** rule (negative values are rejected with `400`).
  - Update ALL four existing coercion sites (`rules/store.go:217`, `rules/engine.go:657`, `web/src/pages/RulesPage.tsx:361`, `web/src/components/rules/RuleEditor.tsx:579`): `engine.allowRateLimit` immediately returns `true` when `maxCount == 0`, `store.go` uses `*int` (or explicit presence handling) so omitted values apply the mode default (`5` for Triggered, `0` for Scheduled) while an explicit `0` is preserved verbatim across create/update, and the frontend allows `min={0}`, switches defaults on mode change for new rules (`5` for Triggered, `0` for Scheduled), and preserves stored `0` across edit/reopen/save.
- **Template Placeholders & Default Webhook Action Bodies (`internal/rules/template.go`)**:
  - Supported placeholders (cross-context or unbound placeholders render as `""`):
    - `inbound_sms`: `{{sms.id}}`, `{{sms.slot}}`, `{{sms.sim_name}}`, `{{sms.sender}}`, `{{sms.sender.toa}}`, `{{sms.body}}`, `{{sms.timestamp}}`
    - `inbound_webhook`: `{{webhook.rule_id}}`, `{{webhook.name}}`, `{{webhook.method}}`, `{{webhook.body}}`, `{{webhook.query}}`, `{{webhook.content_type}}`
    - `schedule`: `{{schedule.cron}}`, `{{schedule.fired_at}}`
    - All modes: `{{cellular.active_slot}}`, `{{cellular.rat}}`, `{{regex.0}}`..`{{regex.9}}`
  - Default Outbound Webhook **action** JSON bodies (when `body_template` is omitted):
    - `inbound_sms`: existing `{"event":"sms_received","sms":{...},"cellular":{...},"matches":[...]}`
    - `inbound_webhook`: `{"event":"webhook_received","webhook":{"rule_id":"...","name":"...","method":"...","body":"...","query":"...","content_type":"..."},"cellular":{...},"matches":[...]}`
    - `schedule`: `{"event":"schedule_triggered","schedule":{"cron":"...","fired_at":"..."},"cellular":{...},"matches":[...]}`
- **Endpoints & Contracts**:
  - `POST /api/rules/cron/validate` → request `{"expression":"..."}`, response `{"valid":true,"timezone":"...","next_runs":["RFC3339",...]}` or `{"valid":false,"error":"..."}`.
  - `POST /api/rules/dry-run` → request extends with `kind`, `trigger_source`, `inbound_webhook_id`, `webhook_sample` (`{rule_id, method, query, headers, body, content_type}`), and `simulated_probes` (`map[string]{status_code, body}` keyed by `"router:<rule_id>"` / `"device:<rule_id>"`; omitted probes default to `{0, ""}` with a trace notice; zero live probes fired).
  - `GET /api/automation/overview` → returns `{rules: {total, enabled, triggered, scheduled}, webhooks: {outbound, inbound, inbound_enabled}, executions_24h: {total, success, failed, rate_limited, skipped}, recent_audit: AuditEntry[]}`. `executions_24h` aggregates automation rows (`trigger_type != 'manual_control'`) in the last 24 hours grouped by `execution_id` with an exhaustive, mutually exclusive priority partition so `total == success + failed + rate_limited + skipped`:
    1. `failed`: ANY row in the execution has `status IN ('failed', 'blocked')`.
    2. `rate_limited`: else ANY row has `status = 'rate_limited'`.
    3. `success`: else ANY row has `status = 'success'` (including all-`success` runs AND mixed `success` + `skipped` runs, e.g., webhook succeeded while `switch_sim` returned `skipped_target_unregistered`).
    4. `skipped`: else (every row in the execution has `status IN ('skipped', 'skipped_stale')`, covering standalone `switch_sim` `skipped_target_unregistered`, stale SMS cutoffs, and scheduler overlap skips `skipped_overlap` which record `status = 'skipped'` with `error_code = 'skipped_overlap'`).
  - `GET /api/rules/audit?limit=100&trigger_type=...&status=...&rule_id=...` (query param `rule_id` filters by automation rule UUID `automation_audit_logs.rule_id`; `status` filters across `success`, `failed`, `blocked`, `rate_limited`, `skipped`, `skipped_stale`).
- **Runtime Scheduler (`rules.CronScheduler`)**: Drives each enabled `schedule` rule's parsed `cron.Schedule` directly in `time.Local` (honoring `TZ`) via a lightweight timer loop (using `sched.Next(...)` with an injectable clock/timer for deterministic tests), reloads immediately on rule CRUD/toggle, and tracks in-flight rule UUIDs (`running map[string]bool`) to skip concurrent overlaps (`status = "skipped"`, `error_code = "skipped_overlap"`, `action_index = -1`, `action_type = "schedule"`). On `Reload()`, for every enabled rule whose `(kind, schedule_preset, cron_expression)` is **unchanged**, retain its pending `nextAt` timer (so editing an unrelated rule never resets an `@every 1h` countdown); when a rule's schedule definition changes, recompute `nextAt = sched.Next(now)`; prune deleted/disabled rules. After dispatching a tick for `nextAt`, compute the subsequent tick as `nextNext := sched.Next(nextAt); if !nextNext.After(now) { nextNext = sched.Next(now) }` so normal wakeup lag causes zero drift while sleep/suspend jumps never replay missed bursts.

### 7. Shell Action Environment Compatibility & Child-Process `E2BIG` Safety (`internal/rules/shellrunner.go`)

- **Legacy SMS Env Retention**: For `inbound_sms` rules, continue emitting all existing `SMS_*` variables verbatim (`SMS_ID`, `SMS_SLOT`, `SMS_SIM_NAME`, `SMS_SENDER`, `SMS_SENDER_TOA`, `SMS_BODY`, `SMS_TIMESTAMP`, `SMS_MATCH_0`..`SMS_MATCH_9`, `SMS_EVENT_JSON`) alongside the unified context-neutral variables (`AUTOMATION_TRIGGER_TYPE`, `AUTOMATION_EVENT_JSON`, `CELLULAR_ACTIVE_SLOT`, `CELLULAR_RAT`, `MATCH_0`..`MATCH_9`).
- **Explicit Event-JSON Schemas & Strict Per-Variable Bounds (`E2BIG` / NUL Prevention)**:
  - Even though the shell prologue streams over `stdin`, any external child binary (`jq`, `curl`, `logger`) invoked inside a user script inherits all exported shell variables through `execve` (which enforces Linux's `128 KiB` `MAX_ARG_STRLEN` per single variable).
  - Strip NUL bytes (`\x00`) from webhook bodies/queries/headers before shell export.
  - Bound EVERY individual exported variable strictly below `128 KiB`:
    - `SMS_BODY <= 64 KiB`, `WEBHOOK_BODY <= 64 KiB` (`413` at receiver), `WEBHOOK_QUERY <= 8 KiB` (`414` at receiver), `WEBHOOK_CONTENT_TYPE <= 512 B` (truncated on ingress), `MATCH_0..9` / `SMS_MATCH_0..9 <= 64 KiB` each.
    - `AUTOMATION_EVENT_JSON` schema per trigger type (explicitly omitting raw HTTP headers):
      - `inbound_sms`: `{"trigger_type":"inbound_sms","sms":{id,slot,sim_name,sender,sender_toa,body,timestamp},"cellular":{active_slot,rat},"matches":[...]}`
      - `inbound_webhook`: `{"trigger_type":"inbound_webhook","webhook":{rule_id,name,method,content_type,query,body,body_truncated},"cellular":{active_slot,rat},"matches":[...]}`
      - `schedule`: `{"trigger_type":"schedule","schedule":{cron,fired_at},"cellular":{active_slot,rat},"matches":[...]}`
    - Pass **BOTH `AUTOMATION_EVENT_JSON` AND legacy `SMS_EVENT_JSON`** through a shared `marshalBoundedEventJSON(..., 96*1024)` serializer: if serialized JSON exceeds `96 KiB`, first truncate embedded `body` (setting `"body_truncated": true`), and if still `> 96 KiB` (for example, an `inbound_sms` rule matching a 64 KiB active-probe response body via `(.+)` whose `matches` array alone would otherwise exceed `128 KiB`, or heavily escaped query bytes), trim embedded `matches` / `query` and set `"event_truncated": true` so BOTH `len(AUTOMATION_EVENT_JSON) <= 96 KiB` and `len(SMS_EVENT_JSON) <= 96 KiB` are unconditionally guaranteed (leaving `WEBHOOK_BODY` and `SMS_BODY` intact at `<= 64 KiB`).
  - For `container` target, keep `cmd.Env` minimal (`PATH`, `HOME`, `LANG`, `TZ`) and stream the POSIX `export ...` prologue + `{\n:\n<user_script>\n} </dev/null` over `cmd.Stdin` (unified with SSH targets).

### 8. Persistent Argon2id Administrator Password, SSE Revocation & Settings Hub (`internal/auth/`, `internal/events/`, Frontend)

- **Password Storage (`golang.org/x/crypto/argon2`)**:
  - Store `admin_password_hash` as a salted Argon2id PHC string (`$argon2id$v=19$m=65536,t=1,p=4$<b64salt>$<b64hash>`, using 16-byte crypto-random salt and 32-byte key via already-present `golang.org/x/crypto/argon2`) and `session_epoch` (random 16-byte hex) in SQLite `app_meta`. Using Argon2id removes `bcrypt`'s 72-byte password truncation/error limit completely so existing long `DASHBOARD_PASSWORD` secrets upgrade seamlessly.
  - Guard Argon2id key derivation (`HandleLogin`, `HandleChangePassword`) behind a bounded semaphore (`cap = 2`, `chan struct{}`) so concurrent unauthenticated login bursts cannot exhaust container RAM (`<= 128 MiB` peak).
  - Derive runtime HMAC signing key as `SHA256(baseSigningKey || ":" || session_epoch)`. Protect `passwordHash` and `signingKey` with `sync.RWMutex`.
- **Startup Precedence**:
  - `config.Load()` parses `DASHBOARD_PASSWORD`, `AUTH_DISABLED`, and `RESET_DASHBOARD_PASSWORD` (`true`/`false`), failing immediately if `RESET_DASHBOARD_PASSWORD=true` with empty `DASHBOARD_PASSWORD`.
  - `auth.NewManager(sqlDB, vault, cfg.DashboardPassword, cfg.AuthDisabled, cfg.ResetDashboardPassword, broker, redactor, logger)`:
    1. If `resetPassword`: always hash `cfg.DashboardPassword` with Argon2id, upsert `admin_password_hash` + fresh `session_epoch` atomically, record `resetEnvActive = true`, and log a `WARN` reminding the operator to unset `RESET_DASHBOARD_PASSWORD` (executes even if `AUTH_DISABLED=true` so re-enabling auth later honors the reset).
    2. If `authDisabled`: bypass browser login; `PUT /api/auth/password` returns `400 Bad Request`.
    3. Else if `admin_password_hash` exists in `app_meta`: load DB hash + `session_epoch` (taking precedence over `DASHBOARD_PASSWORD` across restarts).
    4. Else require non-empty `DASHBOARD_PASSWORD` (fail closed!), hash with Argon2id, and store `admin_password_hash` + `session_epoch`.
  - `GET /api/auth/status` includes `reset_env_active: bool` so Settings → Security displays an amber warning banner whenever `RESET_DASHBOARD_PASSWORD=true` is still active.
- **Password Change (`PUT /api/auth/password`, mounted on `protectedMux` in `server.New`)**:
  - Enforces `auth.Middleware` (authenticated session + `Content-Type: application/json`).
  - Validates `utf8.RuneCountInString(new_password) >= 8` and `len([]byte(new_password)) <= 1024`; verifies `current_password` (`400 Bad Request` on mismatch).
  - Registers `current_password` and `new_password` with `redactor` (and adds `current_password`, `new_password`, `webhook_body`, `probe_body`, `response_body`, `automation_event_json` to `redact.sensitiveKeys`).
  - Atomically updates `admin_password_hash` + rotated `session_epoch` in SQLite, updates in-memory state under lock, calls `broker.DisconnectAll()` (closing all open `/api/events` SSE streams immediately so revoked sessions stop receiving live PII while the current browser reconnects automatically with its refreshed cookie), sets a new `HttpOnly` `SameSite=Lax` session cookie, and returns `200 OK`.
- **Frontend Structure**:
  - `Layout.tsx`: `Cellular` (`/`), `SMS Center` (`/sms`), `Automation` (`/automation`), `Credentials` (`/credentials`), `Settings` (`/settings`).
  - `AutomationLayout.tsx`: persistent sub-nav for **Overview** (`/automation`), **Rules** (`/automation/rules`), **Webhooks** (`/automation/webhooks`), **Audit Log** (`/automation/audit`).
  - `SettingsPage.tsx` (`/settings`): **Router Pool** tab (embedding `RouterSettingsPage`) and **Security** tab (Admin Password change form + `AUTH_DISABLED` / `RESET_DASHBOARD_PASSWORD` banners).
  - `RuleEditor.tsx` / `ExpressionEditor.tsx` / `lib/rules.ts`: load SSH credentials from `/api/credentials` and Outbound/Inbound Webhooks from `/api/automation/webhooks/{outbound,inbound}`; update `tokenizeExpression` for `slot1`/`slot2`, `webhook.*`, `on_router_request_*`, `on_device_request_*`; make default inserted leaves and `send_sms` action defaults context-aware (`recipient: ""` + `slot_mode: "active_data_slot"`, hiding `same_as_incoming` in Scheduled/Inbound Webhook rules); disable `TransformPicker` on `on_*_request_body.*`; preserve `rate_limit_count = 0` on Scheduled rules (`min={0}`); replace the 4 add-action buttons with one unified **Add Action** picker button; support Triggered vs. Scheduled (Extended Cron presets + next-run preview) and updated Dry-Run modal.

## Risks / Trade-offs

- **[eSIM profile readability while Slot 2 is in Physical SIM mode & unobserved empty-eSIM/PIN-locked states]** → Live read-only probes on GL-E5800 `4.10.4` confirmed that Physical SIM mode returns `{"result":{"err_code":20002057,"err_msg":"Curl request failed"}}` (no `profile_list`), `get_slot_failover_config` returns both `esim2_enable` and `slot_type`, `network.interface.modem_cpu` is the sole cellular L3 interface, and router `curl 8.7.1` lacks zlib. Because both live slots currently hold unlocked physical SIMs (`status = 7`), empty-eSIM `profile_list` shape and removed/PIN-locked `SIMStatus` codes were not mutated on live hardware. *Mitigation*: `ParseESIMResponse` fails closed (`esim_status_unavailable`) on `err_code != 0` or missing/null `profile_list` (treating explicit `"profile_list": []` with `err_code == 0` as confirmed empty), `registered` checks `SIMStatus == 7`, and the rule editor UI unconditionally annotates `cellular.esim.available` noting Built-In eSIM mode is required (Task 6.3).
- **[Active HTTP probes adding latency or cellular traffic]** → Mitigated via 3-valued deferred probe evaluation, per-evaluation `(executor, rule_id)` memoization, `10s` HTTP timeout (`+5s` SSH context headroom), exact `64 KiB` header + `64 KiB` body Go-side capture limits with early SSH session close (`SIGPIPE`) canceling large upstream transfers promptly, `>= 1m` minimum cron interval (5-field without seconds), and overlap skipping (`skipped_overlap`); configurable sliding-window rate limits further throttle repeated matched action dispatches.
- **[Operator leaving `RESET_DASHBOARD_PASSWORD=true` set in `compose.yaml`]** → Would reset the UI-changed password on every restart. *Mitigation*: Log a clear startup warning, show a persistent warning banner in **Settings → Security**, and document one-restart removal in `dashboard/compose.yaml` and `dashboard/README.md`.
- **[Default container timezone (`UTC`) for `Daily` cron schedules]** → `compose.yaml` defaults to UTC unless `TZ` is configured. *Mitigation*: Document `TZ` in `dashboard/compose.yaml` and `dashboard/README.md`, and display the active server timezone alongside next-run previews in the rule editor.

## Main-Spec Purpose Updates (For Sync/Archive)

When syncing delta specs into `openspec/specs/` during sync/archive, update the `## Purpose` section of the two broadened/narrowed main specs as follows:

- `openspec/specs/sms-automation-engine/spec.md`:
  > Provides the multi-view Automation Hub (Overview, Rules, Webhooks, and Audit Log) evaluating Triggered (`inbound_sms` and authenticated `inbound_webhook`) and 5-field Extended-Cron Scheduled rules via an authoritative context-scoped Cloudflare `wirefilter`-style expression engine with cellular availability predicates and deferred router/device active HTTP probes, managing encrypted Outbound and Inbound Webhooks, and executing templated SMS, data SIM switch, `stdin`-driven three-target Shell, and context-escaped multi-channel Webhook actions with non-content execution auditing.
- `openspec/specs/credential-vault/spec.md`:
  > Provides a standalone Credential Vault page (`/credentials`) managing self-contained, encrypted `ssh` connection profiles with write-only secret handling, one-click server-side duplication, TOFU host-key pinning, connectivity verification, and reference-integrity protection.

## Migration Plan

1. **Database Upgrade**: On first startup, `db.Open` verifies `master_key_canary` first, then runs schema v2 atomically—creating `outbound_webhooks` and `inbound_webhooks`, migrating any existing `credentials` (`type = 'webhook'`) rows into `outbound_webhooks` with guaranteed-valid `1–64` char unique `rule_id`s (preserving UUIDs), adding trigger/schedule columns to `automation_rules` (defaulting existing rules to `trigger` / `inbound_sms`), and backfilling `automation_audit_logs.execution_id` (grouping legacy multi-action `(rule_id, sms_id)` runs under one deterministic key), `trigger_type`, and `trigger_ref`.
2. **Password Bootstrap**: On first startup against an existing `/data/mudi7.db` without `admin_password_hash`, `auth.NewManager` hashes the existing `DASHBOARD_PASSWORD` (any length up to 1024 bytes) with Argon2id into `app_meta` automatically.
3. **Rollback**: Backing up `/data/mudi7.db` prior to upgrading allows full rollback to the previous image. If an operator forgets a UI-changed password, restarting once with `RESET_DASHBOARD_PASSWORD=true` and `DASHBOARD_PASSWORD=<new>` resets credentials cleanly, then unsetting `RESET_DASHBOARD_PASSWORD` restores UI password persistence.

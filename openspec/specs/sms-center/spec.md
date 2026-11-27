# sms-center Specification

## Purpose

Synchronizes, decodes, normalizes, stores, searches, and sends SMS messages across both Mudi 7 SIM slots without leaving temporary files on the router or duplicating records across spool transitions.

## Requirements

### Requirement: Idempotent Dual-Slot Spool Synchronization, Native Decoding, and Soft-Delete Tombstones
The system SHALL synchronize SMS spool files across `/etc/spool/sms/{incoming,storage,outgoing,checked,sent,failed}` idempotently—verifying complete file reads against reported file sizes, preserving a single message record across `incoming/` -> `storage/` and `outgoing/` -> `checked/` -> `sent/`|`failed/` moves, and retaining a persistent soft-delete tombstone when a message is deleted locally without router spool removal—and SHALL decode `smstools3` spool charsets (`Alphabet: UCS`/`UCS2`/`UNICODE`/`UTF-16BE`, `Alphabet: UTF-8`, and `Alphabet: ISO`/`ISO-8859-15`) natively in the container without creating temporary conversion files on the router.

#### Scenario: Incoming UCS2 CJK message decoded natively and survives `incoming` to `storage` move
- **WHEN** `smstools3` writes an incoming message with `Alphabet: UCS2` into `/etc/spool/sms/incoming/` and the file is subsequently moved to `/etc/spool/sms/storage/`
- **THEN** the system decodes the `UTF-16BE` payload natively in memory with line breaks intact without writing to router `/tmp`, and updates the existing message record without creating a duplicate or re-triggering automation

#### Scenario: Locally deleted SMS does not reappear or replay automation on rescan or restart
- **WHEN** the user deletes an SMS locally in the dashboard while choosing to keep the underlying file in `/etc/spool/sms/` on the router, and the container rescans the spool or restarts
- **THEN** the persistent soft-delete tombstone suppresses re-displaying the message in the inbox and prevents re-evaluating automation rules for that spool file

### Requirement: Sender Normalization, Timestamp Expansion, and Multi-Line Rendering
The system SHALL preserve full `From` header values (including internal spaces and `#`-prefixed or alphanumeric sender IDs), prepend `+` strictly when `From_TOA` contains `international` and `From` does not already begin with `+`, expand two-digit `smstools3` `YY-MM-DD HH:MM:SS` timestamps to four-digit `20YY-MM-DD HH:MM:SS` timestamps in the router's local timezone, record the receiving SIM `Slot` and current SIM friendly name, and render multi-line message bodies (including `smstools3`-combined multipart messages) with exact line breaks preserved.

#### Scenario: International numeric sender vs. alphanumeric sender normalization
- **WHEN** one spool file has `From: 85212345678` with `From_TOA: 91 international` and a second spool file has `From: #CMHK Alert` with non-international `From_TOA`
- **THEN** the first sender is stored and displayed as `+85212345678` and the second sender is stored and displayed intact as `#CMHK Alert`

#### Scenario: Multi-line SMS renders exact line breaks
- **WHEN** the user views an SMS containing multiple paragraphs and blank lines in the dashboard
- **THEN** the UI preserves all newline characters and blank lines without collapsing whitespace or adding artificial indentation

### Requirement: SMS Inbox Filtering, Search, and State Management
The system SHALL provide peer-grouped bubble conversation views with per-message SIM slot indicators and inline Dual-SIM composer slot switching, filterable by SIM slot (`Slot 1`, `Slot 2`, or `All`), direction (`inbound` / `outbound`), and read/unread state, full-text keyword search across sender and body, viewport-aware read-state management (without auto-selecting a conversation on initial page load or filter changes: entering a conversation with unread messages jumps to its earliest unread message, automatically marks unread messages as read as they appear in the visible timeline viewport, and displays a conversation-level `Mark Conversation as Read` control only while unread messages in the active conversation remain outside the visible viewport, alongside per-message mark-as-read/unread controls), and message deletion (local soft-delete by default, with an explicit option to also remove the corresponding file from `/etc/spool/sms/`).

#### Scenario: Filter unread messages on standby SIM slot
- **WHEN** the user filters the SMS view by `Slot 1` and `Unread` and enters a search keyword
- **THEN** the system displays only non-deleted unread messages associated with `Slot 1` matching the keyword in either sender or body without auto-selecting or auto-marking any conversation as read

#### Scenario: Enter conversation with unread messages fitting vs. overflowing the viewport
- **WHEN** the user opens a conversation containing unread messages
- **THEN** the timeline scrolls directly to the earliest unread message, marks each unread message that appears in the visible viewport as read (so all unread messages are marked read automatically once visible, without requiring manual confirmation), and shows `Mark Conversation as Read` only while unread messages in that conversation remain outside the visible viewport

### Requirement: Shell-Free Same-Filesystem Atomic Outbound SMS Spooling and Delivery Tracking
The system SHALL allow composing and queueing outbound SMS messages directly without a confirmation checkbox (supporting ASCII, UTF-8/CJK, leading hyphens, shell metacharacters, multi-line text, and `Cmd+Enter` on macOS / `Ctrl+Enter` on other platforms) to validated dialable numeric recipients (`^\+?[0-9]+$`) via either `Slot 1` or `Slot 2` under DSDS without interrupting the active cellular data session by staging a uniquely named spool file in `/etc/spool/sms/.staging/dash_<uuid>` on the spool filesystem and atomically renaming it into `/etc/spool/sms/outgoing/dash_<uuid>` without shell argument interpolation, and correlating delivery state transitions (`queued` -> `sending` -> `sent` | `failed`) deterministically via that unique spool filename.

#### Scenario: Two identical concurrent outbound SMS messages correlate to distinct delivery outcomes
- **WHEN** two outbound SMS messages with identical recipient and CJK body are queued concurrently (one succeeding into `sent/` and one failing into `failed/`)
- **THEN** each message record tracks its own `dash_<uuid>` spool file deterministically and reflects its exact terminal status (`sent` vs. `failed`) even if an intermediate `checked/` state occurred between polls

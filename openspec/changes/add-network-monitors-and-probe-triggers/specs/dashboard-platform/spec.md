# Spec Delta: dashboard-platform

## MODIFIED Requirements

### Requirement: Dashboard Primary Navigation with Settings and Automation Hub
The system SHALL organize primary top-level navigation into **Cellular** (`/`), **SMS Center** (`/sms`), **Automation** (`/automation`), **Credentials** (`/credentials`), and **Settings** (`/settings`), replacing the standalone **Router Pool** top-level navigation item with **Settings**. **Settings** SHALL present tabbed sections including **Router Pool** and **Security** (administrator password management), and **Automation** SHALL route to the multi-view Automation Hub defined in `sms-automation-engine`.

#### Scenario: Operator navigates to Router Pool and Security tabs under Settings
- **WHEN** an authenticated administrator clicks **Settings** in the primary navigation bar
- **THEN** the dashboard opens `/settings` displaying **Router Pool** and **Security** tabs, and no separate **Router Pool** top-level menu item is shown

#### Scenario: Operator navigates to Automation Hub from primary navigation
- **WHEN** an authenticated administrator clicks **Automation** in the primary navigation bar
- **THEN** the dashboard opens `/automation` and highlights **Automation** as active across `/automation`, `/automation/rules`, `/automation/monitors`, `/automation/webhooks`, and `/automation/audit`

### Requirement: Real-Time Browser Event Streaming
The system SHALL push live updates for router multi-path connection transitions, cellular telemetry refreshes, SIM slot switch progress, newly synchronized or sent SMS messages, network monitor probe rounds and status transitions, and automation rule executions to connected browser clients in real time without requiring manual page refreshes.

#### Scenario: Browser receives live update on state change
- **WHEN** a browser session has an active event stream and a new SMS arrives, a Dashboard SIM switch completes, cellular telemetry reflects an external slot change, or a Network Monitor completes a round or changes state
- **THEN** the system pushes the corresponding event payload (`sms.updated`, `cellular.switch`, `cellular.updated`, or `monitor.updated`) to the browser within 2 seconds of backend ingestion and updates the visible UI state automatically

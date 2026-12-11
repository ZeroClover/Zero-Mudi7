package router

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"

	"zero-mudi7/dashboard/internal/common"
	"zero-mudi7/dashboard/internal/credentials"
	"zero-mudi7/dashboard/internal/events"
	"zero-mudi7/dashboard/internal/redact"
)

const (
	HealthUnprobed  = "unprobed"
	HealthHealthy   = "healthy"
	HealthUnhealthy = "unhealthy"

	SwitchIdle         = "idle"
	SwitchReconnecting = "reconnecting_after_switch"
	SwitchCompleted    = "completed"
	SwitchTimeout      = "timeout"

	SwitchKindManual    = "manual_switch"
	SwitchKindSlotType  = "set_slot_type"
	SwitchKindReconnect = "reconnect_data"

	defaultSwitchCompletedHold = 5 * time.Second
)

var ErrNoRouterEndpoint = errors.New("no enabled router SSH endpoint is connected")

// EndpointInput defines an entry in the ordered router multi-path pool.
type EndpointInput struct {
	CredentialID string `json:"credential_id"`
	Enabled      bool   `json:"enabled"`
}

// EndpointStatus describes an ordered endpoint and its live health/RTT telemetry.
type EndpointStatus struct {
	ID                      string `json:"id"`
	CredentialID            string `json:"credential_id"`
	CredentialName          string `json:"credential_name"`
	Host                    string `json:"host"`
	Port                    int    `json:"port"`
	Username                string `json:"username"`
	Shell                   string `json:"shell"`
	Priority                int    `json:"priority"`
	Enabled                 bool   `json:"enabled"`
	Active                  bool   `json:"active"`
	HealthStatus            string `json:"health_status"`
	RTTMS                   *int64 `json:"rtt_ms"`
	LastProbedAt            string `json:"last_probed_at,omitempty"`
	LastError               string `json:"last_error,omitempty"`
	ConsecutiveHealthyCount int    `json:"-"`
}

// SwitchStatus tracks cellular SIM or slot-type switch reconnect grace progress.
type SwitchStatus struct {
	State          string `json:"state"`
	Kind           string `json:"kind,omitempty"`
	TargetSlot     int    `json:"target_slot,omitempty"`
	TargetType     int    `json:"target_type,omitempty"`
	Slot2WasActive bool   `json:"slot2_was_active,omitempty"`
	StartedAt      string `json:"started_at,omitempty"`
	DeadlineAt     string `json:"deadline_at,omitempty"`
	LastError      string `json:"last_error,omitempty"`
}

// PoolStatus represents the full multi-path connector snapshot exposed via /api/router/status and SSE.
type PoolStatus struct {
	Connected            bool             `json:"connected"`
	ActiveEndpointID     string           `json:"active_endpoint_id,omitempty"`
	ActiveCredentialID   string           `json:"active_credential_id,omitempty"`
	ActiveCredentialName string           `json:"active_credential_name,omitempty"`
	ActiveShell          string           `json:"active_shell,omitempty"`
	IsFallbackPath       bool             `json:"is_fallback_path"`
	ShellMismatchWarning bool             `json:"shell_mismatch_warning"`
	SwitchStatus         SwitchStatus     `json:"switch_status"`
	Endpoints            []EndpointStatus `json:"endpoints"`
}

type managedConn struct {
	endpointID   string
	credentialID string
	shell        string
	client       *ssh.Client

	mu      sync.Mutex
	refs    int64
	retired bool
	closed  bool
}

func (m *managedConn) acquire() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.retired || m.closed {
		return false
	}
	m.refs++
	return true
}

func (m *managedConn) release() {
	m.mu.Lock()
	m.refs--
	shouldClose := m.retired && m.refs <= 0 && !m.closed
	if shouldClose {
		m.closed = true
	}
	m.mu.Unlock()
	if shouldClose && m.client != nil {
		_ = m.client.Close()
	}
}

func (m *managedConn) retire() {
	m.mu.Lock()
	m.retired = true
	shouldClose := m.refs <= 0 && !m.closed
	if shouldClose {
		m.closed = true
	}
	m.mu.Unlock()
	if shouldClose && m.client != nil {
		_ = m.client.Close()
	}
}

func (m *managedConn) forceClose() {
	m.mu.Lock()
	m.retired = true
	shouldClose := !m.closed
	if shouldClose {
		m.closed = true
	}
	m.mu.Unlock()
	if shouldClose && m.client != nil {
		_ = m.client.Close()
	}
}

// ConnectorConfig tunes keepalive, probing, and switch grace intervals.
type ConnectorConfig struct {
	KeepaliveInterval    time.Duration
	KeepaliveTimeout     time.Duration
	StandbyProbeInterval time.Duration
	DialTimeout          time.Duration
	SwitchGraceWindow    time.Duration
	SwitchPollInterval   time.Duration
	SwitchCompletedHold  time.Duration
	FailbackThreshold    int
}

// DefaultConnectorConfig returns production intervals aligned with the specification.
func DefaultConnectorConfig(switchGraceSeconds int) ConnectorConfig {
	if switchGraceSeconds <= 0 {
		switchGraceSeconds = 60
	}
	return ConnectorConfig{
		KeepaliveInterval:    10 * time.Second,
		KeepaliveTimeout:     5 * time.Second,
		StandbyProbeInterval: 60 * time.Second,
		DialTimeout:          8 * time.Second,
		SwitchGraceWindow:    time.Duration(switchGraceSeconds) * time.Second,
		SwitchPollInterval:   2 * time.Second,
		SwitchCompletedHold:  defaultSwitchCompletedHold,
		FailbackThreshold:    2,
	}
}

// Connector manages priority-ordered multi-path SSH sessions to the Mudi 7 router.
type Connector struct {
	db       *sql.DB
	creds    *credentials.Service
	broker   *events.Broker
	redactor *redact.Redactor
	logger   *slog.Logger
	cfg      ConnectorConfig

	stateMu      sync.RWMutex
	endpoints    []*EndpointStatus
	activeID     string
	switchState  SwitchStatus
	switchCancel context.CancelFunc
	switchSeq    uint64

	connMu     sync.RWMutex
	activeConn *managedConn

	connectMu  sync.Mutex
	onTopology func()
	closed     atomic.Bool

	// Optional overrides for active HTTP probe timings/command (zero values use production defaults).
	probeSSHDeadline time.Duration
	probeCloseGrace  time.Duration
	probeExecCmd     string
}

// NewConnector initializes the multi-path router SSH connector from persisted router_endpoints.
func NewConnector(
	db *sql.DB,
	creds *credentials.Service,
	broker *events.Broker,
	redactor *redact.Redactor,
	logger *slog.Logger,
	cfg ConnectorConfig,
) (*Connector, error) {
	if cfg.FailbackThreshold <= 0 {
		cfg.FailbackThreshold = 2
	}
	if cfg.KeepaliveInterval <= 0 {
		cfg.KeepaliveInterval = 10 * time.Second
	}
	if cfg.KeepaliveTimeout <= 0 {
		cfg.KeepaliveTimeout = 5 * time.Second
	}
	if cfg.StandbyProbeInterval <= 0 {
		cfg.StandbyProbeInterval = 60 * time.Second
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 8 * time.Second
	}
	if cfg.SwitchGraceWindow <= 0 {
		cfg.SwitchGraceWindow = 60 * time.Second
	}
	if cfg.SwitchPollInterval <= 0 {
		cfg.SwitchPollInterval = 2 * time.Second
	}
	if cfg.SwitchCompletedHold <= 0 {
		cfg.SwitchCompletedHold = defaultSwitchCompletedHold
	}

	c := &Connector{
		db:          db,
		creds:       creds,
		broker:      broker,
		redactor:    redactor,
		logger:      logger,
		cfg:         cfg,
		switchState: SwitchStatus{State: SwitchIdle},
	}
	if err := c.reloadFromDB(); err != nil {
		return nil, err
	}
	if creds != nil {
		creds.OnUpdate(func(credID string) {
			c.HandleCredentialUpdated(credID)
		})
	}
	return c, nil
}

// SetOnTopologyChange registers a callback invoked when active path or fallback state changes.
func (c *Connector) SetOnTopologyChange(fn func()) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	c.onTopology = fn
}

func (c *Connector) notifyTopology() {
	c.stateMu.RLock()
	fn := c.onTopology
	c.stateMu.RUnlock()
	if fn != nil {
		fn()
	}
	if c.broker != nil {
		c.broker.Publish("router.status", c.Status())
	}
}

func (c *Connector) reloadFromDB() error {
	rows, err := c.db.Query(`
		SELECT ep.id, ep.credential_id, ep.priority, ep.enabled, c.name, c.config_json
		FROM router_endpoints ep
		JOIN credentials c ON c.id = ep.credential_id
		WHERE c.type = 'ssh'
		ORDER BY ep.priority ASC, ep.created_at ASC
	`)
	if err != nil {
		return fmt.Errorf("load router_endpoints: %w", err)
	}
	defer func() { _ = rows.Close() }()

	c.stateMu.Lock()
	prevByID := make(map[string]*EndpointStatus, len(c.endpoints))
	for _, ep := range c.endpoints {
		prevByID[ep.ID] = ep
	}

	var list []*EndpointStatus
	for rows.Next() {
		var ep EndpointStatus
		var enabledInt int
		var cfgJSON string
		if err := rows.Scan(&ep.ID, &ep.CredentialID, &ep.Priority, &enabledInt, &ep.CredentialName, &cfgJSON); err != nil {
			c.stateMu.Unlock()
			return err
		}
		ep.Enabled = enabledInt != 0
		var sshCfg credentials.SSHConfig
		if err := json.Unmarshal([]byte(cfgJSON), &sshCfg); err == nil {
			ep.Host = sshCfg.Host
			ep.Port = sshCfg.Port
			ep.Username = sshCfg.Username
			ep.Shell = sshCfg.Shell
		}
		if prev, ok := prevByID[ep.ID]; ok {
			ep.HealthStatus = prev.HealthStatus
			ep.RTTMS = prev.RTTMS
			ep.LastProbedAt = prev.LastProbedAt
			ep.LastError = prev.LastError
			ep.ConsecutiveHealthyCount = prev.ConsecutiveHealthyCount
		} else {
			var fallback *EndpointStatus
			for _, p := range prevByID {
				if p.CredentialID == ep.CredentialID {
					fallback = p
					break
				}
			}
			if fallback != nil {
				ep.HealthStatus = fallback.HealthStatus
				ep.RTTMS = fallback.RTTMS
				ep.LastProbedAt = fallback.LastProbedAt
				ep.LastError = fallback.LastError
				ep.ConsecutiveHealthyCount = fallback.ConsecutiveHealthyCount
			} else {
				ep.HealthStatus = HealthUnprobed
			}
		}
		list = append(list, &ep)
	}
	if err := rows.Err(); err != nil {
		c.stateMu.Unlock()
		return err
	}
	c.endpoints = list
	c.stateMu.Unlock()
	return nil
}

// SetEndpoints validates and persists the ordered list of router SSH endpoints,
// immediately promoting any newly higher-priority reachable path without aborting in-flight commands.
func (c *Connector) SetEndpoints(ctx context.Context, inputs []EndpointInput) (PoolStatus, error) {
	seen := make(map[string]struct{}, len(inputs))
	for _, in := range inputs {
		if in.CredentialID == "" {
			return PoolStatus{}, &credentials.ValidationError{Message: "credential_id is required"}
		}
		if _, dup := seen[in.CredentialID]; dup {
			return PoolStatus{}, &credentials.ValidationError{Message: "duplicate credential_id in router pool"}
		}
		seen[in.CredentialID] = struct{}{}

		dc, err := c.creds.GetDecrypted(in.CredentialID)
		if err != nil {
			return PoolStatus{}, err
		}
		if dc.Type != credentials.TypeSSH || dc.SSHConfig == nil {
			return PoolStatus{}, &credentials.ValidationError{Message: fmt.Sprintf("credential %q is not an ssh credential", dc.Name)}
		}
		if dc.SSHConfig.Shell != "sh" && dc.SSHConfig.Shell != "bash" {
			return PoolStatus{}, &credentials.ValidationError{
				Message: fmt.Sprintf("router credential %q uses unsupported shell %q (must be sh or bash)", dc.Name, dc.SSHConfig.Shell),
			}
		}
	}

	tx, err := c.db.Begin()
	if err != nil {
		return PoolStatus{}, err
	}
	defer func() { _ = tx.Rollback() }()

	type existingMeta struct {
		id        string
		createdAt string
	}
	existingByCred := make(map[string]existingMeta)
	existingRows, err := tx.Query(`SELECT credential_id, id, created_at FROM router_endpoints`)
	if err == nil {
		for existingRows.Next() {
			var credID, epID, createdAt string
			if scanErr := existingRows.Scan(&credID, &epID, &createdAt); scanErr == nil {
				existingByCred[credID] = existingMeta{id: epID, createdAt: createdAt}
			}
		}
		_ = existingRows.Close()
	}

	if _, err := tx.Exec(`DELETE FROM router_endpoints`); err != nil {
		return PoolStatus{}, err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for idx, in := range inputs {
		en := 0
		if in.Enabled {
			en = 1
		}
		epID := uuid.NewString()
		createdAt := now
		if prev, ok := existingByCred[in.CredentialID]; ok {
			epID = prev.id
			if prev.createdAt != "" {
				createdAt = prev.createdAt
			}
		}
		if _, err := tx.Exec(
			`INSERT INTO router_endpoints (id, credential_id, priority, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)`,
			epID, in.CredentialID, idx+1, en, createdAt, now,
		); err != nil {
			return PoolStatus{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return PoolStatus{}, err
	}

	if err := c.reloadFromDB(); err != nil {
		return PoolStatus{}, err
	}

	// Re-evaluate active connection against new priorities.
	_ = c.reconcileActive(ctx)
	c.notifyTopology()
	return c.Status(), nil
}

// HandleCredentialUpdated forces reconnect when an active or configured router credential is modified.
func (c *Connector) HandleCredentialUpdated(credID string) {
	c.stateMu.RLock()
	relevant := false
	isActive := false
	for _, ep := range c.endpoints {
		if ep.CredentialID == credID {
			relevant = true
			if ep.ID == c.activeID {
				isActive = true
			}
		}
	}
	c.stateMu.RUnlock()
	if !relevant {
		return
	}
	_ = c.reloadFromDB()
	c.stateMu.Lock()
	for _, ep := range c.endpoints {
		if ep.CredentialID == credID {
			ep.HealthStatus = HealthUnprobed
			ep.ConsecutiveHealthyCount = 0
			ep.LastError = ""
		}
	}
	c.stateMu.Unlock()
	if isActive {
		c.clearActiveConn()
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.cfg.DialTimeout)
	defer cancel()
	_ = c.reconcileActive(ctx)
	c.notifyTopology()
}

// Start runs background keepalive and standby probing loops until ctx is cancelled.
func (c *Connector) Start(ctx context.Context) {
	// Initial non-blocking connect attempt
	go func() {
		dialCtx, cancel := context.WithTimeout(ctx, c.cfg.DialTimeout)
		defer cancel()
		_ = c.ConnectBest(dialCtx)
		c.ProbeAll(ctx)
	}()

	go c.keepaliveLoop(ctx)
	go c.probeLoop(ctx)
}

func (c *Connector) keepaliveLoop(ctx context.Context) {
	ticker := time.NewTicker(c.cfg.KeepaliveInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			c.closed.Store(true)
			c.stateMu.Lock()
			if c.switchCancel != nil {
				c.switchCancel()
			}
			c.stateMu.Unlock()
			c.clearActiveConn()
			return
		case <-ticker.C:
			mc := c.acquireActiveConn()
			if mc == nil {
				dialCtx, cancel := context.WithTimeout(ctx, c.cfg.DialTimeout)
				_ = c.ConnectBest(dialCtx)
				cancel()
				continue
			}
			err := c.sendDropbearSafeKeepalive(mc.client)
			epID := mc.endpointID
			mc.release()
			if err != nil {
				c.markEndpointUnhealthy(epID, err)
				c.failoverFrom(ctx, epID)
			}
		}
	}
}

// sendDropbearSafeKeepalive sends keepalive@openssh.com and ONLY treats transport errors/timeouts (err != nil)
// as failures, ignoring ok == false unknown-request replies returned by Dropbear.
func (c *Connector) sendDropbearSafeKeepalive(client *ssh.Client) error {
	if client == nil {
		return errors.New("nil ssh client")
	}
	errCh := make(chan error, 1)
	go func() {
		_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
		errCh <- err
	}()
	timer := time.NewTimer(c.cfg.KeepaliveTimeout)
	defer timer.Stop()
	select {
	case err := <-errCh:
		return err
	case <-timer.C:
		return errors.New("ssh keepalive timeout")
	}
}

func (c *Connector) probeLoop(ctx context.Context) {
	ticker := time.NewTicker(c.cfg.StandbyProbeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.ProbeAll(ctx)
		}
	}
}

// ProbeAll probes all enabled endpoints, updates RTT/health, and promotes any higher-priority path
// that reaches FailbackThreshold consecutive healthy checks.
func (c *Connector) ProbeAll(ctx context.Context) {
	c.stateMu.RLock()
	eps := make([]EndpointStatus, 0, len(c.endpoints))
	for _, ep := range c.endpoints {
		if ep.Enabled {
			eps = append(eps, *ep)
		}
	}
	activeID := c.activeID
	c.stateMu.RUnlock()

	if len(eps) == 0 {
		return
	}

	activePriority := 1 << 30
	for _, ep := range eps {
		if ep.ID == activeID {
			activePriority = ep.Priority
			break
		}
	}

	type probeResult struct {
		ep  EndpointStatus
		rtt int64
		err error
	}
	results := make([]probeResult, len(eps))
	var wg sync.WaitGroup
	for i := range eps {
		wg.Add(1)
		go func(idx int, ep EndpointStatus) {
			defer wg.Done()
			if ctx.Err() != nil {
				results[idx] = probeResult{ep: ep, err: ctx.Err()}
				return
			}
			probeCtx, cancel := context.WithTimeout(ctx, c.cfg.DialTimeout)
			rtt, err := c.probeEndpoint(probeCtx, ep.CredentialID)
			cancel()
			results[idx] = probeResult{ep: ep, rtt: rtt, err: err}
		}(i, eps[i])
	}
	wg.Wait()
	if ctx.Err() != nil {
		return
	}

	var promoteCandidate *EndpointStatus
	nowStr := time.Now().UTC().Format(time.RFC3339)
	c.stateMu.Lock()
	for _, pr := range results {
		for _, target := range c.endpoints {
			if target.ID == pr.ep.ID {
				target.LastProbedAt = nowStr
				if pr.err != nil {
					target.HealthStatus = HealthUnhealthy
					target.ConsecutiveHealthyCount = 0
					target.LastError = c.scrub(pr.err.Error())
					target.RTTMS = nil
				} else {
					target.HealthStatus = HealthHealthy
					target.ConsecutiveHealthyCount++
					target.LastError = ""
					rttCopy := pr.rtt
					target.RTTMS = &rttCopy
					if (activeID == "" || target.Priority < activePriority) &&
						target.ConsecutiveHealthyCount >= c.cfg.FailbackThreshold &&
						promoteCandidate == nil {
						cp := *target
						promoteCandidate = &cp
					}
				}
				break
			}
		}
	}
	c.stateMu.Unlock()

	if promoteCandidate != nil && promoteCandidate.ID != activeID {
		dialCtx, cancel := context.WithTimeout(ctx, c.cfg.DialTimeout)
		_ = c.promoteEndpoint(dialCtx, promoteCandidate.ID)
		cancel()
	}
	c.notifyTopology()
}

func (c *Connector) probeEndpoint(ctx context.Context, credID string) (int64, error) {
	dc, err := c.creds.GetDecrypted(credID)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	client, _, _, err := credentials.DialSSH(ctx, c.creds, dc, c.cfg.DialTimeout)
	if err != nil {
		return 0, err
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = client.Close()
		case <-done:
		}
	}()
	defer func() { _ = client.Close() }()
	sess, err := client.NewSession()
	if err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return 0, err
	}
	defer func() { _ = sess.Close() }()
	if err := sess.Run("true"); err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return 0, err
	}
	return time.Since(start).Milliseconds(), nil
}

func (c *Connector) reconcileActive(ctx context.Context) error {
	c.stateMu.RLock()
	var current *EndpointStatus
	var topEnabled *EndpointStatus
	for _, ep := range c.endpoints {
		if ep.Enabled && topEnabled == nil {
			topEnabled = ep
		}
		if ep.ID == c.activeID {
			current = ep
		}
	}
	c.stateMu.RUnlock()

	if topEnabled == nil {
		c.clearActiveConn()
		return nil
	}
	if current == nil || !current.Enabled {
		c.clearActiveConn()
		return c.ConnectBest(ctx)
	}
	// If a higher-priority endpoint exists and is not known unhealthy, attempt promotion
	if topEnabled.ID != current.ID && topEnabled.HealthStatus != HealthUnhealthy {
		if err := c.promoteEndpoint(ctx, topEnabled.ID); err == nil {
			return nil
		}
	}
	return nil
}

// ConnectBest dials the highest-priority enabled reachable endpoint.
func (c *Connector) ConnectBest(ctx context.Context) error {
	c.connectMu.Lock()
	defer c.connectMu.Unlock()

	if mc := c.acquireActiveConn(); mc != nil {
		mc.release()
		return nil
	}

	c.stateMu.RLock()
	eps := make([]EndpointStatus, 0, len(c.endpoints))
	for _, ep := range c.endpoints {
		if ep.Enabled {
			eps = append(eps, *ep)
		}
	}
	c.stateMu.RUnlock()

	var lastErr error
	for _, ep := range eps {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := c.dialAndSetActive(ctx, ep); err == nil {
			c.notifyTopology()
			return nil
		} else {
			lastErr = err
		}
	}
	if lastErr != nil {
		return lastErr
	}
	return ErrNoRouterEndpoint
}

func (c *Connector) failoverFrom(ctx context.Context, failedID string) {
	if c.logger != nil {
		c.logger.Warn("failing over router ssh path", "failed_endpoint_id", failedID)
	}
	c.connectMu.Lock()
	defer c.connectMu.Unlock()

	c.connMu.Lock()
	if c.activeConn != nil && c.activeConn.endpointID == failedID {
		old := c.activeConn
		c.activeConn = nil
		old.retire()
	}
	c.connMu.Unlock()

	c.stateMu.Lock()
	if c.activeID == failedID {
		c.activeID = ""
	}
	eps := make([]EndpointStatus, 0, len(c.endpoints))
	for _, ep := range c.endpoints {
		if ep.Enabled && ep.ID != failedID {
			eps = append(eps, *ep)
		}
	}
	c.stateMu.Unlock()

	for _, ep := range eps {
		dialCtx, cancel := context.WithTimeout(ctx, c.cfg.DialTimeout)
		err := c.dialAndSetActive(dialCtx, ep)
		cancel()
		if err == nil {
			c.notifyTopology()
			return
		}
	}
	// Fallback: retry even the failed endpoint in case all paths blipped simultaneously.
	c.stateMu.RLock()
	var failedEP *EndpointStatus
	for _, ep := range c.endpoints {
		if ep.Enabled && ep.ID == failedID {
			cp := *ep
			failedEP = &cp
			break
		}
	}
	c.stateMu.RUnlock()
	if failedEP != nil {
		dialCtx, cancel := context.WithTimeout(ctx, c.cfg.DialTimeout)
		_ = c.dialAndSetActive(dialCtx, *failedEP)
		cancel()
	}
	c.notifyTopology()
}

func (c *Connector) promoteEndpoint(ctx context.Context, targetID string) error {
	c.connectMu.Lock()
	defer c.connectMu.Unlock()

	c.stateMu.RLock()
	var target *EndpointStatus
	for _, ep := range c.endpoints {
		if ep.ID == targetID && ep.Enabled {
			cp := *ep
			target = &cp
			break
		}
	}
	c.stateMu.RUnlock()
	if target == nil {
		return ErrNoRouterEndpoint
	}
	err := c.dialAndSetActive(ctx, *target)
	if err == nil {
		c.notifyTopology()
	}
	return err
}

func (c *Connector) dialAndSetActive(ctx context.Context, ep EndpointStatus) error {
	dc, err := c.creds.GetDecrypted(ep.CredentialID)
	if err != nil {
		c.markEndpointUnhealthy(ep.ID, err)
		return err
	}
	start := time.Now()
	client, _, _, err := credentials.DialSSH(ctx, c.creds, dc, c.cfg.DialTimeout)
	if err != nil {
		c.markEndpointUnhealthy(ep.ID, err)
		return err
	}
	rtt := time.Since(start).Milliseconds()

	mc := &managedConn{
		endpointID:   ep.ID,
		credentialID: ep.CredentialID,
		shell:        dc.SSHConfig.Shell,
		client:       client,
	}

	c.connMu.Lock()
	old := c.activeConn
	c.activeConn = mc
	c.connMu.Unlock()
	if old != nil {
		old.retire()
	}

	c.stateMu.Lock()
	c.activeID = ep.ID
	for _, item := range c.endpoints {
		if item.ID == ep.ID {
			item.HealthStatus = HealthHealthy
			item.LastProbedAt = time.Now().UTC().Format(time.RFC3339)
			item.LastError = ""
			rttCopy := rtt
			item.RTTMS = &rttCopy
			if item.ConsecutiveHealthyCount == 0 {
				item.ConsecutiveHealthyCount = 1
			}
		}
	}
	c.stateMu.Unlock()
	if c.logger != nil {
		c.logger.Info("connected active router ssh path", "endpoint_id", ep.ID, "credential_id", ep.CredentialID, "rtt_ms", rtt)
	}
	return nil
}

func (c *Connector) markEndpointUnhealthy(epID string, err error) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	for _, ep := range c.endpoints {
		if ep.ID == epID {
			ep.HealthStatus = HealthUnhealthy
			ep.ConsecutiveHealthyCount = 0
			ep.LastProbedAt = time.Now().UTC().Format(time.RFC3339)
			ep.LastError = c.scrub(err.Error())
			ep.RTTMS = nil
			break
		}
	}
}

func (c *Connector) acquireActiveConn() *managedConn {
	c.connMu.RLock()
	mc := c.activeConn
	if mc != nil && !mc.acquire() {
		mc = nil
	}
	c.connMu.RUnlock()
	return mc
}

// IsConnected reports whether the connector currently holds an active, non-retired router SSH session.
func (c *Connector) IsConnected() bool {
	mc := c.acquireActiveConn()
	if mc == nil {
		return false
	}
	mc.release()
	return true
}

func (c *Connector) clearActiveConn() {
	c.connMu.Lock()
	old := c.activeConn
	c.activeConn = nil
	c.connMu.Unlock()
	if old != nil {
		if c.closed.Load() {
			old.forceClose()
		} else {
			old.retire()
		}
	}
	c.stateMu.Lock()
	c.activeID = ""
	c.stateMu.Unlock()
}

// ActiveCredentialShell returns the active router endpoint's configured shell ("sh" or "bash") and credential ID.
func (c *Connector) ActiveCredentialShell() (credID string, shell string, ok bool) {
	mc := c.acquireActiveConn()
	if mc != nil {
		defer mc.release()
		return mc.credentialID, mc.shell, true
	}
	c.stateMu.RLock()
	defer c.stateMu.RUnlock()
	for _, ep := range c.endpoints {
		if ep.Enabled {
			return ep.CredentialID, ep.Shell, true
		}
	}
	return "", "", false
}

// RunCommand executes a command on the active router SSH path, failing over cleanly on transport failure.
// When stdin is non-nil, its bytes are buffered once so retries after transport failover replay identically.
func (c *Connector) RunCommand(ctx context.Context, cmd string, stdin io.Reader) (stdout []byte, stderr []byte, err error) {
	return c.runCommand(ctx, cmd, stdin, true)
}

// RunCommandNoRetry executes a non-idempotent command once on the active router SSH path without re-running on
// failover, while still marking a failed/timed-out path unhealthy and triggering path failover when appropriate.
func (c *Connector) RunCommandNoRetry(ctx context.Context, cmd string, stdin io.Reader) (stdout []byte, stderr []byte, err error) {
	return c.runCommand(ctx, cmd, stdin, false)
}

func (c *Connector) runCommand(ctx context.Context, cmd string, stdin io.Reader, retryOnFailover bool) (stdout []byte, stderr []byte, err error) {
	var stdinBytes []byte
	if stdin != nil {
		var readErr error
		stdinBytes, readErr = io.ReadAll(stdin)
		if readErr != nil {
			return nil, nil, readErr
		}
	}
	newStdin := func() io.Reader {
		if stdin == nil {
			return nil
		}
		return bytes.NewReader(stdinBytes)
	}

	mc := c.acquireActiveConn()
	if mc == nil {
		if err := c.ConnectBest(ctx); err != nil {
			return nil, nil, err
		}
		mc = c.acquireActiveConn()
		if mc == nil {
			return nil, nil, ErrNoRouterEndpoint
		}
	}

	out, errOut, runErr := execOnManagedConn(ctx, mc, cmd, newStdin())
	epID := mc.endpointID
	mc.release()
	if runErr == nil {
		return out, errOut, nil
	}
	var exitErr *ssh.ExitError
	if errors.As(runErr, &exitErr) {
		return out, errOut, runErr
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return out, errOut, runErr
	}

	// Transport failure or command deadline exceeded -> mark endpoint unhealthy and fail over.
	c.markEndpointUnhealthy(epID, runErr)
	if c.logger != nil {
		c.logger.Warn("router ssh command failed", "endpoint_id", epID, "retry_on_failover", retryOnFailover, "error", c.scrub(runErr.Error()))
	}
	if !c.closed.Load() {
		failCtx := ctx
		var failCancel context.CancelFunc
		if errors.Is(runErr, context.DeadlineExceeded) || ctx.Err() != nil {
			failCtx, failCancel = context.WithTimeout(context.Background(), c.cfg.DialTimeout)
		}
		c.failoverFrom(failCtx, epID)
		if failCancel != nil {
			failCancel()
		}
	}
	if !retryOnFailover || ctx.Err() != nil {
		return out, errOut, runErr
	}

	mc2 := c.acquireActiveConn()
	if mc2 == nil {
		return out, errOut, runErr
	}
	defer mc2.release()
	return execOnManagedConn(ctx, mc2, cmd, newStdin())
}

// OpenShellSession opens a bare interpreter session (e.g., "sh -s" or "bash -s") on the active router SSH connection.
func (c *Connector) OpenShellSession(ctx context.Context, interpCmd string, stdin io.Reader, maxOutputBytes int) (stdout []byte, stderr []byte, stdoutTotal int, stderrTotal int, exitCode int, err error) {
	mc := c.acquireActiveConn()
	if mc == nil {
		if err := c.ConnectBest(ctx); err != nil {
			return nil, nil, 0, 0, -1, err
		}
		mc = c.acquireActiveConn()
		if mc == nil {
			return nil, nil, 0, 0, -1, ErrNoRouterEndpoint
		}
	}

	outBuf := common.NewCappedBuffer(maxOutputBytes)
	errBuf := common.NewCappedBuffer(maxOutputBytes)

	sess, setupErr := startSessionWithContext(ctx, mc.client, func() {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			mc.forceClose()
		}
	}, func(s *ssh.Session) {
		if stdin != nil {
			s.Stdin = stdin
		}
		s.Stdout = outBuf
		s.Stderr = errBuf
	}, interpCmd)
	epID := mc.endpointID
	if setupErr != nil {
		mc.release()
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			c.markEndpointUnhealthy(epID, setupErr)
			if !c.closed.Load() {
				failCtx, failCancel := context.WithTimeout(context.Background(), c.cfg.DialTimeout)
				c.failoverFrom(failCtx, epID)
				failCancel()
			}
		}
		return nil, nil, 0, 0, -1, setupErr
	}
	defer func() {
		_ = sess.Close()
		mc.release()
	}()

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- sess.Wait()
	}()

	select {
	case waitErr := <-waitCh:
		outSnap, outTotal := outBuf.Snapshot()
		errSnap, errTotal := errBuf.Snapshot()
		if waitErr == nil {
			return outSnap, errSnap, outTotal, errTotal, 0, nil
		}
		var exitErr *ssh.ExitError
		if errors.As(waitErr, &exitErr) {
			return outSnap, errSnap, outTotal, errTotal, exitErr.ExitStatus(), waitErr
		}
		return outSnap, errSnap, outTotal, errTotal, -1, waitErr
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGTERM)
		select {
		case <-waitCh:
		case <-time.After(300 * time.Millisecond):
			_ = sess.Signal(ssh.SIGKILL)
			_ = sess.Close()
			select {
			case <-waitCh:
			case <-time.After(1 * time.Second):
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					mc.forceClose()
				}
			}
		}
		outSnap, outTotal := outBuf.Snapshot()
		errSnap, errTotal := errBuf.Snapshot()
		return outSnap, errSnap, outTotal, errTotal, -1, ctx.Err()
	}
}

func execOnManagedConn(ctx context.Context, mc *managedConn, cmd string, stdin io.Reader) ([]byte, []byte, error) {
	var outBuf, errBuf lockedBuffer
	sess, setupErr := startSessionWithContext(ctx, mc.client, func() {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			mc.forceClose()
		}
	}, func(s *ssh.Session) {
		if stdin != nil {
			s.Stdin = stdin
		}
		s.Stdout = &outBuf
		s.Stderr = &errBuf
	}, cmd)
	if setupErr != nil {
		return nil, nil, setupErr
	}
	defer func() { _ = sess.Close() }()

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- sess.Wait()
	}()
	select {
	case err := <-waitCh:
		return outBuf.Bytes(), errBuf.Bytes(), err
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGTERM)
		_ = sess.Close()
		select {
		case <-waitCh:
		case <-time.After(500 * time.Millisecond):
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				mc.forceClose()
			}
		}
		return outBuf.Bytes(), errBuf.Bytes(), ctx.Err()
	}
}

func startSessionWithContext(
	ctx context.Context,
	client *ssh.Client,
	onCancel func(),
	setup func(*ssh.Session),
	cmd string,
) (*ssh.Session, error) {
	if client == nil {
		return nil, ErrNoRouterEndpoint
	}
	type startRes struct {
		sess *ssh.Session
		err  error
	}
	ch := make(chan startRes, 1)
	go func() {
		sess, err := client.NewSession()
		if err != nil {
			ch <- startRes{err: err}
			return
		}
		if setup != nil {
			setup(sess)
		}
		if err := sess.Start(cmd); err != nil {
			_ = sess.Close()
			ch <- startRes{err: err}
			return
		}
		ch <- startRes{sess: sess}
	}()

	select {
	case res := <-ch:
		return res.sess, res.err
	case <-ctx.Done():
		if onCancel != nil {
			onCancel()
		}
		go func() {
			if res := <-ch; res.sess != nil {
				_ = res.sess.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// EnterSwitchWindow puts the connector into reconnecting_after_switch state and polls verifyFn
// until target state confirms or the configurable grace window expires.
func (c *Connector) EnterSwitchWindow(
	parentCtx context.Context,
	kind string,
	targetSlot int,
	targetType int,
	slot2WasActive bool,
	verifyFn func(context.Context) (bool, error),
	onComplete func(ok bool, errMsg string),
) {
	c.stateMu.Lock()
	c.switchSeq++
	mySeq := c.switchSeq
	if c.switchCancel != nil {
		c.switchCancel()
	}
	now := time.Now().UTC()
	deadline := now.Add(c.cfg.SwitchGraceWindow)
	switchCtx, switchCancel := context.WithCancel(parentCtx)
	winCtx, winCancel := context.WithDeadline(switchCtx, deadline)
	c.switchCancel = switchCancel
	c.switchState = SwitchStatus{
		State:          SwitchReconnecting,
		Kind:           kind,
		TargetSlot:     targetSlot,
		TargetType:     targetType,
		Slot2WasActive: slot2WasActive,
		StartedAt:      now.Format(time.RFC3339),
		DeadlineAt:     deadline.Format(time.RFC3339),
	}
	c.stateMu.Unlock()
	c.notifyTopology()
	if c.logger != nil {
		c.logger.Info("entered switch reconnect grace window", "kind", kind, "target_slot", targetSlot, "target_type", targetType)
	}

	go func() {
		defer switchCancel()
		defer winCancel()
		ticker := time.NewTicker(c.cfg.SwitchPollInterval)
		defer ticker.Stop()

		checkOnce := func() (bool, error) {
			dialCtx, dCancel := context.WithTimeout(winCtx, c.cfg.DialTimeout)
			_ = c.ConnectBest(dialCtx)
			dCancel()
			return verifyFn(winCtx)
		}

		for {
			if ok, _ := checkOnce(); ok {
				winCancel()
				c.stateMu.Lock()
				superseded := c.switchSeq != mySeq
				if !superseded {
					c.switchState.State = SwitchCompleted
					c.switchState.LastError = ""
				}
				c.stateMu.Unlock()
				if superseded {
					if onComplete != nil {
						onComplete(false, "switch_superseded")
					}
					return
				}
				if c.logger != nil {
					c.logger.Info("switch grace window completed", "kind", kind, "target_slot", targetSlot, "status", "success")
				}
				if onComplete != nil {
					onComplete(true, "")
				}
				c.notifyTopology()

				timer := time.NewTimer(c.cfg.SwitchCompletedHold)
				defer timer.Stop()
				select {
				case <-switchCtx.Done():
					return
				case <-timer.C:
					if c.closed.Load() {
						return
					}
					c.stateMu.Lock()
					reset := c.switchSeq == mySeq && c.switchState.State == SwitchCompleted
					if reset {
						c.switchState = SwitchStatus{State: SwitchIdle}
					}
					c.stateMu.Unlock()
					if reset && !c.closed.Load() {
						c.notifyTopology()
					}
					return
				}
			}

			select {
			case <-winCtx.Done():
				c.stateMu.Lock()
				superseded := c.switchSeq != mySeq
				errMsg := fmt.Sprintf("switch timeout after %s waiting for %s confirmation", c.cfg.SwitchGraceWindow, kind)
				if !superseded {
					c.switchState.State = SwitchTimeout
					c.switchState.LastError = errMsg
				}
				c.stateMu.Unlock()
				if superseded {
					if onComplete != nil {
						onComplete(false, "switch_superseded")
					}
					return
				}
				if c.logger != nil {
					c.logger.Warn("switch grace window timed out", "kind", kind, "target_slot", targetSlot, "status", "switch_timeout")
				}
				if onComplete != nil {
					onComplete(false, errMsg)
				}
				c.notifyTopology()
				return
			case <-ticker.C:
			}
		}
	}()
}

// SwitchGraceWindow returns the configured reconnect grace window duration for SIM/slot-type switches.
func (c *Connector) SwitchGraceWindow() time.Duration {
	if c == nil {
		return 60 * time.Second
	}
	return c.cfg.SwitchGraceWindow
}

// Status returns the current multi-path pool status snapshot.
func (c *Connector) Status() PoolStatus {
	c.stateMu.RLock()
	defer c.stateMu.RUnlock()

	eps := make([]EndpointStatus, 0, len(c.endpoints))
	var firstEnabledID string
	var activeEP *EndpointStatus
	shellsSeen := make(map[string]struct{})
	for _, ep := range c.endpoints {
		cp := *ep
		cp.Active = ep.ID == c.activeID && c.activeID != ""
		if ep.Enabled {
			if firstEnabledID == "" {
				firstEnabledID = ep.ID
			}
			if ep.Shell != "" {
				shellsSeen[ep.Shell] = struct{}{}
			}
		}
		if cp.Active {
			epCopy := cp
			activeEP = &epCopy
		}
		eps = append(eps, cp)
	}

	connected := false
	if mc := c.acquireActiveConn(); mc != nil {
		connected = true
		mc.release()
	}

	ps := PoolStatus{
		Connected:            connected,
		ShellMismatchWarning: len(shellsSeen) > 1,
		SwitchStatus:         c.switchState,
		Endpoints:            eps,
	}
	if activeEP != nil {
		ps.ActiveEndpointID = activeEP.ID
		ps.ActiveCredentialID = activeEP.CredentialID
		ps.ActiveCredentialName = activeEP.CredentialName
		ps.ActiveShell = activeEP.Shell
		ps.IsFallbackPath = firstEnabledID != "" && activeEP.ID != firstEnabledID
	}
	return ps
}

func (c *Connector) scrub(s string) string {
	if c.redactor != nil {
		return c.redactor.ScrubString(s)
	}
	return s
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockedBuffer) Bytes() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]byte(nil), l.buf.Bytes()...)
}

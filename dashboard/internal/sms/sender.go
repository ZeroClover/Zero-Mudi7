package sms

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"zero-mudi7/dashboard/internal/cellular"
	"zero-mudi7/dashboard/internal/events"
	"zero-mudi7/dashboard/internal/redact"
	"zero-mudi7/dashboard/internal/router"
)

var (
	ErrInvalidRecipient = errors.New("recipient must be a dialable numeric phone number matching ^\\+?[0-9]+$")
	reDialableRecipient = regexp.MustCompile(`^\+?[0-9]+$`)
)

// SendRequest represents an outbound SMS submission.
type SendRequest struct {
	Slot      int    `json:"slot"`
	Recipient string `json:"recipient"`
	Body      string `json:"body"`
	Confirmed bool   `json:"confirmed"`
}

// Sender writes outbound SMS files atomically via same-filesystem .staging -> outgoing rename.
type Sender struct {
	store     *Store
	connector *router.Connector
	cellular  *cellular.Collector
	broker    *events.Broker
	redactor  *redact.Redactor
	syncer    *Syncer
}

// NewSender creates an outbound SMS Sender.
func NewSender(
	store *Store,
	connector *router.Connector,
	cell *cellular.Collector,
	broker *events.Broker,
	redactor *redact.Redactor,
	syncer *Syncer,
) *Sender {
	return &Sender{
		store:     store,
		connector: connector,
		cellular:  cell,
		broker:    broker,
		redactor:  redactor,
		syncer:    syncer,
	}
}

// ValidateRecipient enforces ^\+?[0-9]+$ (rejecting newlines, spaces, and non-numeric senders).
func ValidateRecipient(recipient string) (normalized string, toa string, err error) {
	trimmed := strings.TrimSpace(recipient)
	if !reDialableRecipient.MatchString(trimmed) || strings.ContainsAny(recipient, "\r\n") {
		return "", "", ErrInvalidRecipient
	}
	if strings.HasPrefix(trimmed, "+") {
		return trimmed, "international", nil
	}
	return trimmed, "National", nil
}

// FormatOutboundSpool formats an smstools3 outgoing file compatible with GL-E5800 smsd.
func FormatOutboundSpool(recipient, toa string, slot int, body string) []byte {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "To: %s\n", recipient)
	fmt.Fprintf(&buf, "Alphabet: UTF-8\n")
	fmt.Fprintf(&buf, "Bus: cpu\n")
	fmt.Fprintf(&buf, "Slot: %d\n", slot)
	fmt.Fprintf(&buf, "To_TOA: %s\n", toa)
	buf.WriteByte('\n')
	buf.WriteString(strings.ReplaceAll(body, "\r\n", "\n"))
	return buf.Bytes()
}

// Send stages an outbound spool file on the router's /etc/spool/sms filesystem via SSH stdin
// and atomically moves it into /etc/spool/sms/outgoing/dash_<uuid>.
func (s *Sender) Send(ctx context.Context, req SendRequest) (*Message, error) {
	if req.Slot != 1 && req.Slot != 2 {
		return nil, fmt.Errorf("slot must be 1 or 2")
	}
	if req.Body == "" {
		return nil, fmt.Errorf("sms body cannot be empty")
	}
	recipient, toa, err := ValidateRecipient(req.Recipient)
	if err != nil {
		return nil, err
	}

	registerPhoneSecret(s.redactor, recipient)

	simName := ""
	if s.cellular != nil {
		snap := s.cellular.CurrentSnapshot(24)
		for _, sl := range snap.Slots {
			if sl.Slot == req.Slot {
				simName = sl.FriendlyName
				break
			}
		}
	}

	id := uuid.NewString()
	basename := "dash_" + strings.ReplaceAll(id, "-", "")
	spoolPayload := FormatOutboundSpool(recipient, toa, req.Slot, req.Body)
	sum := sha256.Sum256(spoolPayload)
	now := time.Now().UTC()

	msg := Message{
		ID:              id,
		Direction:       "outbound",
		Slot:            req.Slot,
		SimName:         simName,
		Recipient:       recipient,
		RecipientTOA:    toa,
		Body:            req.Body,
		SpoolDir:        "staging",
		SpoolBasename:   basename,
		ContentHash:     hex.EncodeToString(sum[:]),
		Status:          "queued",
		IsRead:          true,
		RouterTimestamp: now.Format("2006-01-02 15:04:05"),
		ReceivedAt:      now.Format(time.RFC3339),
	}
	if err := s.store.InsertQueuedOutbound(msg); err != nil {
		return nil, err
	}

	stagePath := fmt.Sprintf("%s/.staging/%s", spoolRoot, basename)
	outgoingPath := fmt.Sprintf("%s/outgoing/%s", spoolRoot, basename)

	// Step 1: stream file bytes over SSH stdin into .staging on the same overlayfs mount without retrying drained stdin.
	// Explicitly unlink .staging file on any write/chmod/mv error.
	stageCmd := fmt.Sprintf(
		`mkdir -p %s/.staging && chmod 0750 %s/.staging && cat > %s && chmod 0660 %s`,
		spoolRoot, spoolRoot, posixQuote(stagePath), posixQuote(stagePath),
	)
	if _, errOut, err := s.connector.RunCommandNoRetry(ctx, stageCmd, bytes.NewReader(spoolPayload)); err != nil {
		_, _, _ = s.connector.RunCommand(context.Background(), "rm -f "+posixQuote(stagePath), nil)
		_ = s.store.UpdateOutboundStatus(id, "failed", "failed")
		if s.syncer != nil && s.syncer.logger != nil {
			s.syncer.logger.Warn("failed staging outbound sms", "sms_id", id, "slot", req.Slot, "status", "failed")
		}
		return nil, fmt.Errorf("stage outbound sms failed (%s): %w", string(errOut), err)
	}

	// Step 2: same-filesystem atomic rename into outgoing/
	mvCmd := fmt.Sprintf(`mv %s %s`, posixQuote(stagePath), posixQuote(outgoingPath))
	if _, errOut, err := s.connector.RunCommandNoRetry(ctx, mvCmd, nil); err != nil {
		_, _, _ = s.connector.RunCommand(context.Background(), "rm -f "+posixQuote(stagePath), nil)
		_ = s.store.UpdateOutboundStatus(id, "failed", "failed")
		if s.syncer != nil && s.syncer.logger != nil {
			s.syncer.logger.Warn("failed committing outbound sms", "sms_id", id, "slot", req.Slot, "status", "failed")
		}
		return nil, fmt.Errorf("commit outbound sms failed (%s): %w", string(errOut), err)
	}

	_ = s.store.UpdateOutboundStatus(id, "outgoing", "queued")
	if s.syncer != nil && s.syncer.logger != nil {
		s.syncer.logger.Info("queued outbound sms", "sms_id", id, "slot", req.Slot, "status", "queued")
	}
	if s.broker != nil {
		s.broker.Publish("sms.updated", map[string]any{"updated": true})
	}
	if s.syncer != nil {
		s.syncer.TriggerSync()
	}
	return s.store.Get(id)
}

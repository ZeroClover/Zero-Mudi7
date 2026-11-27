package sms

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/unicode"

	"zero-mudi7/dashboard/internal/crypto"
	"zero-mudi7/dashboard/internal/credentials"
	"zero-mudi7/dashboard/internal/db"
	"zero-mudi7/dashboard/internal/events"
	"zero-mudi7/dashboard/internal/redact"
	"zero-mudi7/dashboard/internal/router"
)

func TestParserUCS2ISOAndSenderNormalization(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)

	// Multi-line CJK UCS2 spool file
	cjkBody := "尊敬的用户：\n\n您的验证码是 123456\n请勿泄露。"
	utf16Body, err := unicode.UTF16(unicode.BigEndian, unicode.IgnoreBOM).NewEncoder().Bytes([]byte(cjkBody))
	if err != nil {
		t.Fatal(err)
	}
	rawUCS2 := append([]byte("From: 15550100123\nFrom_TOA: 91 international\nSent: 26-11-25 10:00:00\nReceived: 26-11-25 10:00:05\nSlot: 2\nAlphabet: UCS2\nCharset: UTF-16BE\n\n"), utf16Body...)

	m1, err := ParseSpoolFile(rawUCS2, "incoming", "GSM2.1", loc)
	if err != nil {
		t.Fatal(err)
	}
	if m1.Sender != "+15550100123" || m1.Slot != 2 || m1.Body != cjkBody || m1.RouterTimestamp != "2026-11-25 10:00:05" {
		t.Fatalf("unexpected UCS2 parsed message: %+v", m1)
	}

	// ISO-8859-15 + #Carrier Alert sender with spaces and hash
	isoText := "Votre solde est 15€.\nLigne 2"
	isoBody, err := charmap.ISO8859_15.NewEncoder().Bytes([]byte(isoText))
	if err != nil {
		t.Fatal(err)
	}
	rawISO := append([]byte("From: #Carrier Alert\nFrom_TOA: d0 alphanumeric\nSent: 26-11-25 11:00:00\nReceived: 26-11-25 11:00:01\nSlot: 1\nAlphabet: ISO-8859-15\n\n"), isoBody...)

	m2, err := ParseSpoolFile(rawISO, "incoming", "GSM1.1", loc)
	if err != nil {
		t.Fatal(err)
	}
	if m2.Sender != "#Carrier Alert" || m2.Slot != 1 || m2.Body != isoText {
		t.Fatalf("unexpected ISO parsed message: %+v", m2)
	}
}

type fakeSpoolRouter struct {
	mu           sync.Mutex
	clockStr     string
	files        map[string][]byte // e.g. "incoming/GSM1.1" -> bytes
	truncateNext atomic.Bool
	truncateFile string
	failStage    atomic.Bool
	dropOnStage  atomic.Bool
	failSweep    atomic.Bool
	cmds         []string
}

func newFakeSpoolRouter(clockStr string) *fakeSpoolRouter {
	return &fakeSpoolRouter{
		clockStr: clockStr,
		files:    make(map[string][]byte),
	}
}

func (f *fakeSpoolRouter) startSSH(t *testing.T) (string, int) {
	t.Helper()
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
	}
	srvCfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, chans, reqs, err := ssh.NewServerConn(c, srvCfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, reqs2, _ := nc.Accept()
					go func() {
						defer func() { _ = ch.Close() }()
						for r := range reqs2 {
							if r.Type != "exec" {
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
								continue
							}
							var payload struct{ Cmd string }
							_ = ssh.Unmarshal(r.Payload, &payload)
							if r.WantReply {
								_ = r.Reply(true, nil)
							}
							stdinBytes, _ := io.ReadAll(ch)
							if f.dropOnStage.Load() && strings.Contains(payload.Cmd, "/.staging/") && strings.Contains(payload.Cmd, "cat >") {
								// Simulate mid-upload TCP/SSH drop after consuming stdin!
								_ = ch.Close()
								_ = c.Close()
								return
							}
							out, code := f.handleExec(payload.Cmd, stdinBytes)
							if len(out) > 0 {
								_, _ = ch.Write(out)
							}
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: code}))
							return
						}
					}()
				}
			}(conn)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return host, port
}

func (f *fakeSpoolRouter) handleExec(cmd string, stdin []byte) ([]byte, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cmds = append(f.cmds, cmd)

	switch {
	case strings.Contains(cmd, "/etc/spool/sms/.staging/dash_*"):
		if f.failSweep.Swap(false) {
			return []byte("rm: read-only file system"), 1
		}
		for k := range f.files {
			if strings.HasPrefix(k, ".staging/dash_") {
				delete(f.files, k)
			}
		}
		return nil, 0

	case strings.HasPrefix(cmd, "rm -f "):
		rest := strings.TrimPrefix(cmd, "rm -f ")
		for _, tok := range strings.Fields(rest) {
			target := strings.Trim(tok, "'")
			rel := strings.TrimPrefix(target, spoolRoot+"/")
			delete(f.files, rel)
		}
		return nil, 0

	case strings.Contains(cmd, "===CLOCK==="):
		var sb strings.Builder
		sb.WriteString("===CLOCK===\n")
		sb.WriteString(f.clockStr + "\n")
		sb.WriteString("===STAT===\n")
		for k, v := range f.files {
			if strings.HasPrefix(k, ".") {
				continue
			}
			sb.WriteString(spoolRoot + "/" + k + " " + strconv.Itoa(len(v)) + " 1700000000\n")
		}
		return []byte(sb.String()), 0

	case strings.HasPrefix(cmd, "cat "):
		target := strings.Trim(strings.TrimPrefix(cmd, "cat "), "'")
		rel := strings.TrimPrefix(target, spoolRoot+"/")
		data, ok := f.files[rel]
		if !ok {
			return nil, 1
		}
		if f.truncateFile == rel && len(data) > 2 {
			f.truncateFile = ""
			return data[:len(data)-2], 0
		}
		if f.truncateNext.Swap(false) && len(data) > 2 {
			return data[:len(data)-2], 0
		}
		return data, 0

	case strings.Contains(cmd, "cat > "):
		if f.failStage.Swap(false) {
			return []byte("simulated write error"), 1
		}
		// Extract stage path between "cat > '" and "'"
		idx := strings.Index(cmd, "cat > '")
		rest := cmd[idx+len("cat > '"):]
		end := strings.IndexByte(rest, '\'')
		stageRel := strings.TrimPrefix(rest[:end], spoolRoot+"/")
		f.files[stageRel] = append([]byte(nil), stdin...)
		return nil, 0

	case strings.HasPrefix(cmd, "mv "):
		parts := strings.Split(cmd, "' '")
		if len(parts) == 2 {
			src := strings.TrimPrefix(strings.TrimPrefix(parts[0], "mv '"), spoolRoot+"/")
			dst := strings.TrimPrefix(strings.TrimSuffix(parts[1], "'"), spoolRoot+"/")
			if data, ok := f.files[src]; ok {
				f.files[dst] = data
				delete(f.files, src)
				return nil, 0
			}
		}
		return []byte("mv failed"), 1
	}
	return nil, 0
}

func TestSpoolSyncerBackfillTimezoneTruncateTombstoneAndAtomicSend(t *testing.T) {
	// Router is UTC+8 at 2026-11-25 18:00:00 +0800
	fake := newFakeSpoolRouter("2026-11-25 18:00:00 +0800")
	// Pre-existing file (initial backfill) + stale leftover in .staging
	fake.files["incoming/GSM1.backfill"] = []byte("From: 55501\nSent: 26-11-25 17:58:00\nReceived: 26-11-25 17:58:00\nSlot: 1\nAlphabet: UTF-8\n\nInitial backfill")
	fake.files[".staging/dash_remnant"] = []byte("stale")

	host, port := fake.startSSH(t)

	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "sms-test-key")
	sqlDB, _ := db.Open(dir, vault)
	defer func() { _ = sqlDB.Close() }()
	red := redact.NewRedactor()
	logger := redact.NewLogger(&bytes.Buffer{}, "debug", red)
	broker := events.NewBroker()
	credSvc := credentials.NewService(sqlDB, vault, red)
	c1, _ := credSvc.Create(credentials.SaveRequest{
		Name:       "Router",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: host, Port: port, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	conn, _ := router.NewConnector(sqlDB, credSvc, broker, red, logger, router.DefaultConnectorConfig(60))
	_, _ = conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: c1.ID, Enabled: true}})

	store := NewStore(sqlDB)
	syncer := NewSyncer(store, conn, nil, broker, red, logger, 5*time.Second, 10*time.Minute)
	sender := NewSender(store, conn, nil, broker, red, syncer)

	var freshBodies []string
	var staleBodies []string
	syncer.SetAutomationHooks(
		func(_ context.Context, m Message) { freshBodies = append(freshBodies, m.Body) },
		func(_ context.Context, m Message) { staleBodies = append(staleBodies, m.Body) },
	)

	// 1. Initial sync -> sweeps .staging remnant, stores backfill without triggering automation
	if err := syncer.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, exists := fake.files[".staging/dash_remnant"]; exists {
		t.Fatal("expected stale .staging remnant to be swept at startup")
	}
	if len(freshBodies) != 0 {
		t.Fatalf("backfill must NOT trigger fresh automation, got %v", freshBodies)
	}

	// 2. Truncated read is rejected, then succeeds on next poll
	fake.files["incoming/GSM1.fresh"] = []byte("From: +15550100123\nFrom_TOA: 91 international\nSent: 26-11-25 17:57:00\nReceived: 26-11-25 17:57:00\nSlot: 1\nAlphabet: UTF-8\n\nFresh message UTC+8")
	fake.files["incoming/GSM1.stale"] = []byte("From: 55501\nSent: 26-11-25 17:30:00\nReceived: 26-11-25 17:30:00\nSlot: 1\nAlphabet: UTF-8\n\nOld 30m backlog")
	fake.truncateNext.Store(true)

	if err := syncer.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Retry without truncation -> both ingested; fresh triggers (3m old in +0800), stale skipped (30m old)
	if err := syncer.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(freshBodies) != 1 || freshBodies[0] != "Fresh message UTC+8" {
		t.Fatalf("expected 1 fresh trigger respecting router +0800 timezone, got %v", freshBodies)
	}
	if len(staleBodies) != 1 || staleBodies[0] != "Old 30m backlog" {
		t.Fatalf("expected 1 stale skip, got %v", staleBodies)
	}

	// 3. Move incoming -> storage does NOT duplicate or re-trigger; soft delete persists across real Syncer restart
	fake.mu.Lock()
	fake.files["storage/GSM1.fresh"] = fake.files["incoming/GSM1.fresh"]
	delete(fake.files, "incoming/GSM1.fresh")
	fake.mu.Unlock()
	if err := syncer.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	msgs, _ := store.List(ListFilter{})
	if len(msgs) != 3 {
		t.Fatalf("expected 3 deduplicated messages after move, got %d", len(msgs))
	}
	if len(freshBodies) != 1 {
		t.Fatalf("moving to storage must not re-trigger automation, got %d", len(freshBodies))
	}

	// Soft-delete GSM1.fresh locally -> must not reappear even after a fresh Syncer (simulating process restart)
	var freshID string
	for _, m := range msgs {
		if m.SpoolBasename == "GSM1.fresh" {
			freshID = m.ID
		}
	}
	if _, err := store.SoftDelete(freshID); err != nil {
		t.Fatal(err)
	}
	restartedSyncer := NewSyncer(store, conn, nil, broker, red, logger, 5*time.Second, 10*time.Minute)
	var restartFresh int
	restartedSyncer.SetAutomationHooks(
		func(_ context.Context, _ Message) { restartFresh++ },
		nil,
	)
	if err := restartedSyncer.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	msgsAfterDel, _ := store.List(ListFilter{})
	for _, m := range msgsAfterDel {
		if m.ID == freshID {
			t.Fatal("soft-deleted message resurrected on restart resync")
		}
	}
	if restartFresh != 0 {
		t.Fatalf("expected 0 fresh triggers on restart resync, got %d", restartFresh)
	}

	// 4. Interrupted staging upload -> failed row status, unlinked staging file, absent from outgoing/
	fake.failStage.Store(true)
	if _, err := sender.Send(context.Background(), SendRequest{Slot: 1, Recipient: "+15550109999", Body: "fail test"}); err == nil {
		t.Fatal("expected failed staging upload error")
	}
	for k := range fake.files {
		if strings.HasPrefix(k, ".staging/") || strings.HasPrefix(k, "outgoing/") {
			t.Fatalf("expected staging cleaned and nothing in outgoing/, found %s", k)
		}
	}
	allOut, _ := store.List(ListFilter{Direction: "outbound"})
	if len(allOut) != 1 || allOut[0].Status != "failed" {
		t.Fatalf("expected failed outbound row, got %+v", allOut)
	}
	fake.failStage.Store(false)

	// 4b. Transport drop during staging upload with second path available MUST NOT retry drained stdin into outgoing/
	fake.dropOnStage.Store(true)
	if _, err := sender.Send(context.Background(), SendRequest{Slot: 1, Recipient: "+15550109999", Body: "drop test"}); err == nil {
		t.Fatal("expected transport-dropped staging upload to fail instead of committing empty/truncated file")
	}
	fake.dropOnStage.Store(false)
	for k := range fake.files {
		if strings.HasPrefix(k, ".staging/") || strings.HasPrefix(k, "outgoing/") {
			t.Fatalf("expected .staging and outgoing/ clean after staging transport drop, found %s", k)
		}
	}

	// 5. Two identical concurrent outbound sends correlate deterministically to sent vs failed
	var sendWG sync.WaitGroup
	var out1, out2 *Message
	var err1, err2 error
	sendWG.Add(2)
	go func() {
		defer sendWG.Done()
		out1, err1 = sender.Send(context.Background(), SendRequest{Slot: 2, Recipient: "+15550108888", Body: "并发中文\n第二行"})
	}()
	go func() {
		defer sendWG.Done()
		out2, err2 = sender.Send(context.Background(), SendRequest{Slot: 2, Recipient: "+15550108888", Body: "并发中文\n第二行"})
	}()
	sendWG.Wait()
	if err1 != nil || err2 != nil {
		t.Fatalf("concurrent sends failed: err1=%v err2=%v", err1, err2)
	}
	if out1.SpoolBasename == out2.SpoolBasename {
		t.Fatal("concurrent identical sends must have distinct spool basenames")
	}
	fake.mu.Lock()
	fake.files["sent/"+out1.SpoolBasename] = fake.files["outgoing/"+out1.SpoolBasename]
	delete(fake.files, "outgoing/"+out1.SpoolBasename)
	fake.files["failed/"+out2.SpoolBasename] = fake.files["outgoing/"+out2.SpoolBasename]
	delete(fake.files, "outgoing/"+out2.SpoolBasename)
	fake.mu.Unlock()

	if err := syncer.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	got1, _ := store.Get(out1.ID)
	got2, _ := store.Get(out2.ID)
	if got1.Status != "sent" || got2.Status != "failed" {
		t.Fatalf("expected distinct correlation sent/failed, got %s / %s", got1.Status, got2.Status)
	}

	// 6. LIKE wildcard escaping, non-poisoning of Redactor with SMS body words, and unparseable timestamp -> stale
	if _, _, err := store.UpsertInbound(Message{
		ID:            "like-pct",
		Direction:     "inbound",
		Slot:          1,
		Sender:        "+15550105555",
		Body:          "100% usage notice",
		SpoolDir:      "incoming",
		SpoolBasename: "GSM1.pct",
		ContentHash:   "pct1",
		Status:        "received",
		ReceivedAt:    time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	pctMatches, _ := store.List(ListFilter{Query: "100%"})
	if len(pctMatches) != 1 || pctMatches[0].ID != "like-pct" {
		t.Fatalf("expected escaped %% query to match only 1 row, got %d", len(pctMatches))
	}

	fake.mu.Lock()
	fake.files["incoming/GSM1.badword"] = []byte("From: +15550100124\nFrom_TOA: 91 international\nSent: bad-ts\nReceived: bad-ts\nSlot: 1\nAlphabet: UTF-8\n\nmismatch")
	fake.mu.Unlock()
	if err := restartedSyncer.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if scrubbed := red.ScrubString("ssh host key mismatch occurred"); !strings.Contains(scrubbed, "mismatch") {
		t.Fatalf("SMS body corrupted global redactor: %q", scrubbed)
	}
	badMsgs, _ := store.List(ListFilter{Query: "mismatch"})
	if len(badMsgs) != 1 || badMsgs[0].AutomationSkipReason != "skipped_stale" {
		t.Fatalf("expected unparseable timestamp SMS to fail closed as skipped_stale, got %+v", badMsgs)
	}

	// Ensure unused imports don't linger
	_ = os.DevNull
	_ = filepath.Join
}

func TestInitialBackfillRetryAndSweepAndDeleteError(t *testing.T) {
	fake := newFakeSpoolRouter("2026-11-25 18:00:00 +0800")
	fake.files["incoming/GSM1.pre"] = []byte("From: +15550100123\nFrom_TOA: 91 international\nSent: 26-11-25 17:58:00\nReceived: 26-11-25 17:58:00\nSlot: 1\nAlphabet: UTF-8\n\nExisting before first sync")
	fake.files[".staging/dash_leftover"] = []byte("old")
	host, port := fake.startSSH(t)

	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "sms-test-key2")
	sqlDB, _ := db.Open(dir, vault)
	defer func() { _ = sqlDB.Close() }()
	red := redact.NewRedactor()
	logger := redact.NewLogger(&bytes.Buffer{}, "debug", red)
	broker := events.NewBroker()
	credSvc := credentials.NewService(sqlDB, vault, red)
	c1, _ := credSvc.Create(credentials.SaveRequest{
		Name:       "Router",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: host, Port: port, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	conn, _ := router.NewConnector(sqlDB, credSvc, broker, red, logger, router.DefaultConnectorConfig(60))
	store := NewStore(sqlDB)
	syncer := NewSyncer(store, conn, nil, broker, red, logger, 5*time.Second, 10*time.Minute)
	var freshCount int
	syncer.SetAutomationHooks(func(_ context.Context, _ Message) { freshCount++ }, nil)

	// 1. SyncOnce before any endpoint configured fails, and MUST NOT mark sweptStage=true
	if err := syncer.SyncOnce(context.Background()); err == nil {
		t.Fatal("expected error syncing before endpoint is configured")
	}

	// 2. Configure endpoint, simulate truncated first read -> backfill must remain incomplete and NOT fire fresh on pass 2!
	_, _ = conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: c1.ID, Enabled: true}})
	fake.truncateNext.Store(true)
	if err := syncer.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, exists := fake.files[".staging/dash_leftover"]; exists {
		t.Fatal("expected deferred .staging sweep to execute once router connected")
	}
	if err := syncer.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if freshCount != 0 {
		t.Fatalf("expected truncated initial backfill NOT to fire fresh automation on pass 2, got %d", freshCount)
	}

	// 3. Disconnecting connector causes DeleteFromRouterSpool to return an error (preventing false deleted_spool:true)
	_, _ = conn.SetEndpoints(context.Background(), nil)
	if err := syncer.DeleteFromRouterSpool(context.Background(), "incoming", "GSM1.pre"); err == nil {
		t.Fatal("expected error deleting spool while router endpoint disconnected")
	}
}

func TestBackfillCorruptFileSweepRetryOutboundDeleteAndPagination(t *testing.T) {
	fake := newFakeSpoolRouter("2026-11-25 18:00:00 +0800")
	// Corrupt odd-byte UCS2 historical file + valid truncated historical file + stale .staging leftover
	fake.files["incoming/GSM1.corrupt"] = []byte("From: +15550100123\nFrom_TOA: 91 international\nSent: 26-11-25 17:58:00\nReceived: 26-11-25 17:58:00\nSlot: 1\nAlphabet: UCS2\n\nXYZ")
	fake.files["incoming/GSM1.hist"] = []byte("From: +15550100123\nFrom_TOA: 91 international\nSent: 26-11-25 17:58:00\nReceived: 26-11-25 17:58:00\nSlot: 1\nAlphabet: UTF-8\n\nHistorical truncated first")
	fake.files["incoming/GSM1.move"] = []byte("From: +15550100123\nFrom_TOA: 91 international\nSent: 26-11-25 17:59:50\nReceived: 26-11-25 17:59:50\nSlot: 1\nAlphabet: UTF-8\n\nMoved onboarding SMS")
	fake.files[".staging/dash_left"] = []byte("old")
	host, port := fake.startSSH(t)

	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "sms-test-key3")
	sqlDB, _ := db.Open(dir, vault)
	defer func() { _ = sqlDB.Close() }()
	red := redact.NewRedactor()
	logger := redact.NewLogger(&bytes.Buffer{}, "debug", red)
	broker := events.NewBroker()
	credSvc := credentials.NewService(sqlDB, vault, red)
	c1, _ := credSvc.Create(credentials.SaveRequest{
		Name:       "Router",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: host, Port: port, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	conn, _ := router.NewConnector(sqlDB, credSvc, broker, red, logger, router.DefaultConnectorConfig(60))
	_, _ = conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: c1.ID, Enabled: true}})
	store := NewStore(sqlDB)
	syncer := NewSyncer(store, conn, nil, broker, red, logger, 5*time.Second, 10*time.Minute)
	var freshMsgs []Message
	syncer.SetAutomationHooks(func(_ context.Context, m Message) { freshMsgs = append(freshMsgs, m) }, nil)

	// Pass 1: sweep fails cleanly -> .staging remnant kept + retried; explicitly truncate incoming/GSM1.move -> stays pendingBackfill!
	fake.failSweep.Store(true)
	fake.mu.Lock()
	fake.truncateFile = "incoming/GSM1.move"
	fake.mu.Unlock()
	if err := syncer.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := fake.files[".staging/dash_left"]; !ok {
		t.Fatal("expected failed .staging sweep NOT to remove or suppress retry")
	}
	if movedCheck, _ := store.List(ListFilter{Query: "Moved onboarding SMS"}); len(movedCheck) != 0 {
		t.Fatalf("expected truncated incoming/GSM1.move NOT to be stored yet on Pass 1, got %d", len(movedCheck))
	}

	// Simulate smsd moving pending historical GSM1.move from incoming/ -> storage/ while a genuinely new SMS arrives on Pass 2
	fake.mu.Lock()
	if data, ok := fake.files["incoming/GSM1.move"]; ok {
		fake.files["storage/GSM1.move"] = data
		delete(fake.files, "incoming/GSM1.move")
	}
	fake.files["incoming/GSM1.fresh"] = []byte("From: +15550100124\nFrom_TOA: 91 international\nSent: 26-11-25 17:59:59\nReceived: 26-11-25 17:59:59\nSlot: 1\nAlphabet: UTF-8\n\nFresh arrival")
	fake.files["incoming/GSM2.fresh"] = []byte("From: +15550100125\nFrom_TOA: 91 international\nSent: 26-11-25 17:59:59\nReceived: 26-11-25 17:59:59\nSlot: 2\nAlphabet: UTF-8\n\nFresh slot2 arrival")
	fake.mu.Unlock()
	if err := syncer.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := fake.files[".staging/dash_left"]; ok {
		t.Fatal("expected deferred .staging sweep to retry and succeed on Pass 2")
	}
	if done, _ := store.IsInitialBackfillDone(); !done {
		t.Fatal("expected corrupt UCS2 file NOT to keep initial backfill open forever")
	}
	if movedStored, _ := store.List(ListFilter{Query: "Moved onboarding SMS"}); len(movedStored) != 1 || movedStored[0].AutomationSkipReason != "backfill" {
		t.Fatalf("expected moved GSM1.move to ingest as backfill, got %+v", movedStored)
	}
	if len(freshMsgs) != 2 {
		t.Fatalf("expected ONLY 2 genuinely new SMS (Slot 1 & Slot 2) to trigger fresh automation while moved historical stays backfill, got %+v", freshMsgs)
	}
	var sawSlot1Fresh, sawSlot2Fresh bool
	for _, fm := range freshMsgs {
		if fm.Slot == 1 && fm.Body == "Fresh arrival" {
			sawSlot1Fresh = true
		}
		if fm.Slot == 2 && fm.Body == "Fresh slot2 arrival" {
			sawSlot2Fresh = true
		}
	}
	if !sawSlot1Fresh || !sawSlot2Fresh {
		t.Fatalf("expected fresh automation triggers on both Slot 1 and Slot 2, got %+v", freshMsgs)
	}
	slot1Rows, _ := store.List(ListFilter{Slot: 1, Direction: "inbound", Query: "Fresh arrival"})
	slot2Rows, _ := store.List(ListFilter{Slot: 2, Direction: "inbound", Query: "Fresh slot2 arrival"})
	if len(slot1Rows) != 1 || slot1Rows[0].Slot != 1 || slot1Rows[0].SpoolBasename != "GSM1.fresh" {
		t.Fatalf("expected persisted Slot 1 inbound row for GSM1.fresh, got %+v", slot1Rows)
	}
	if len(slot2Rows) != 1 || slot2Rows[0].Slot != 2 || slot2Rows[0].SpoolBasename != "GSM2.fresh" {
		t.Fatalf("expected persisted Slot 2 inbound row for GSM2.fresh, got %+v", slot2Rows)
	}

	// Outbound file moved from outgoing/ to sent/ must still be deleted by DeleteFromRouterSpool(outgoing, name)
	fake.mu.Lock()
	fake.files["sent/dash_moved_out"] = []byte("To: +15550100123\n\nhi")
	fake.mu.Unlock()
	if err := syncer.DeleteFromRouterSpool(context.Background(), "outgoing", "dash_moved_out"); err != nil {
		t.Fatal(err)
	}
	if _, stillThere := fake.files["sent/dash_moved_out"]; stillThere {
		t.Fatal("expected DeleteFromRouterSpool for moved outbound message to remove sent/dash_moved_out")
	}

	// Offset pagination over 205 identical-content inbound SMS returns all distinct rows across 2 pages
	for i := 0; i < 205; i++ {
		_, _, err := store.UpsertInbound(Message{
			ID:            "page-sms-" + strconv.Itoa(i),
			Direction:     "inbound",
			Slot:          1,
			Sender:        "+15550109000",
			Body:          "Identical Carrier Notice",
			SpoolDir:      "incoming",
			SpoolBasename: "GSM1.page." + strconv.Itoa(i),
			ContentHash:   "h-" + strconv.Itoa(i),
			Status:        "received",
			ReceivedAt:    "2026-11-25T10:00:00Z",
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	h := NewHandler(store, syncer, nil)
	mux := http.NewServeMux()
	h.Register(mux)

	req1 := httptest.NewRequest(http.MethodGet, "/api/sms?direction=inbound&q=Identical&limit=200&offset=0", nil)
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, req1)
	var p1 struct {
		Messages []Message `json:"messages"`
		HasMore  bool      `json:"has_more"`
	}
	if err := json.Unmarshal(rec1.Body.Bytes(), &p1); err != nil {
		t.Fatal(err)
	}
	if len(p1.Messages) != 200 || !p1.HasMore {
		t.Fatalf("expected page 1 len=200 has_more=true, got len=%d has_more=%v", len(p1.Messages), p1.HasMore)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/api/sms?direction=inbound&q=Identical&limit=200&offset=200", nil)
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	var p2 struct {
		Messages []Message `json:"messages"`
		HasMore  bool      `json:"has_more"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &p2); err != nil {
		t.Fatal(err)
	}
	if len(p2.Messages) != 5 || p2.HasMore {
		t.Fatalf("expected page 2 len=5 has_more=false, got len=%d has_more=%v", len(p2.Messages), p2.HasMore)
	}
}

func TestMarkReadBatchHandler(t *testing.T) {
	dir := t.TempDir()
	vault, err := crypto.InitVault(dir, "sms-batch-read-key")
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.Open(dir, vault)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqlDB.Close() }()

	store := NewStore(sqlDB)
	for i, id := range []string{"m-1", "m-2", "m-del"} {
		if _, _, err := store.UpsertInbound(Message{
			ID:            id,
			Direction:     "inbound",
			Slot:          1,
			Sender:        "+15550101234",
			Body:          "Body " + strconv.Itoa(i),
			SpoolDir:      "incoming",
			SpoolBasename: "GSM1.batch." + strconv.Itoa(i),
			ContentHash:   "hb-" + strconv.Itoa(i),
			Status:        "received",
			IsRead:        false,
			ReceivedAt:    "2026-11-27T10:0" + strconv.Itoa(i) + ":00Z",
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.SoftDelete("m-del"); err != nil {
		t.Fatal(err)
	}

	h := NewHandler(store, nil, nil)
	mux := http.NewServeMux()
	h.Register(mux)

	// Empty ids rejected
	emptyReq := httptest.NewRequest(http.MethodPatch, "/api/sms/read", strings.NewReader(`{"ids":[],"is_read":true}`))
	emptyRec := httptest.NewRecorder()
	mux.ServeHTTP(emptyRec, emptyReq)
	if emptyRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty ids, got %d", emptyRec.Code)
	}

	// Batch mark read ignores soft-deleted and missing IDs and deduplicates valid IDs
	batchReq := httptest.NewRequest(
		http.MethodPatch,
		"/api/sms/read",
		strings.NewReader(`{"ids":["m-1","m-2","m-1","m-del","missing-id"],"is_read":true}`),
	)
	batchRec := httptest.NewRecorder()
	mux.ServeHTTP(batchRec, batchReq)
	if batchRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for batch read, got %d: %s", batchRec.Code, batchRec.Body.String())
	}
	var resp struct {
		Messages []Message `json:"messages"`
	}
	if err := json.Unmarshal(batchRec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Messages) != 2 {
		t.Fatalf("expected 2 updated messages, got %d (%+v)", len(resp.Messages), resp.Messages)
	}
	for _, m := range resp.Messages {
		if !m.IsRead {
			t.Fatalf("expected message %s to be marked read", m.ID)
		}
	}
	if deleted, err := store.Get("m-del"); err != nil || deleted.IsRead {
		t.Fatalf("expected soft-deleted message to remain unchanged, got err=%v is_read=%v", err, deleted.IsRead)
	}
}

package sms

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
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

	"zero-mudi7/dashboard/internal/credentials"
	"zero-mudi7/dashboard/internal/crypto"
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
	onWaitProbe  func(basename string)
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

	case strings.HasPrefix(cmd, "removed=0; for f in "):
		rest := strings.TrimPrefix(cmd, "removed=0; for f in ")
		if idx := strings.Index(rest, "; do "); idx >= 0 {
			rest = rest[:idx]
		}
		removed := false
		for _, tok := range strings.Fields(rest) {
			target := strings.Trim(tok, "'")
			rel := strings.TrimPrefix(target, spoolRoot+"/")
			if _, ok := f.files[rel]; ok {
				delete(f.files, rel)
				removed = true
			}
		}
		if removed {
			return []byte("1\n"), 0
		}
		return []byte("0\n"), 0

	case strings.HasPrefix(cmd, "rm -f "):
		rest := strings.TrimPrefix(cmd, "rm -f ")
		for _, tok := range strings.Fields(rest) {
			target := strings.Trim(tok, "'")
			rel := strings.TrimPrefix(target, spoolRoot+"/")
			delete(f.files, rel)
		}
		return nil, 0

	case strings.Contains(cmd, "echo sent; elif [ -f "):
		// Extract basename from '/etc/spool/sms/sent/<base>'
		marker := spoolRoot + "/sent/"
		idx := strings.Index(cmd, marker)
		if idx >= 0 {
			rest := cmd[idx+len(marker):]
			if end := strings.IndexByte(rest, '\''); end >= 0 {
				base := rest[:end]
				if f.onWaitProbe != nil {
					f.onWaitProbe(base)
				}
				switch {
				case f.files["sent/"+base] != nil:
					return []byte("sent\n"), 0
				case f.files["failed/"+base] != nil:
					return []byte("failed\n"), 0
				case f.files["checked/"+base] != nil:
					return []byte("checked\n"), 0
				case f.files["outgoing/"+base] != nil:
					return []byte("outgoing\n"), 0
				default:
					return []byte("missing\n"), 0
				}
			}
		}
		return []byte("missing\n"), 0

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

	case strings.Contains(cmd, "===SMS_BATCH_FILE==="):
		var out bytes.Buffer
		for _, line := range strings.Split(strings.TrimSpace(string(stdin)), "\n") {
			target := strings.TrimSpace(line)
			if target == "" {
				continue
			}
			rel := strings.TrimPrefix(target, spoolRoot+"/")
			data, ok := f.files[rel]
			if !ok {
				out.WriteString("===SMS_BATCH_FILE=== " + target + " -1\n")
				continue
			}
			payload := data
			if f.truncateFile == rel && len(data) > 2 {
				f.truncateFile = ""
				payload = data[:len(data)-2]
			} else if f.truncateNext.Swap(false) && len(data) > 2 {
				payload = data[:len(data)-2]
			}
			out.WriteString("===SMS_BATCH_FILE=== " + target + " " + strconv.Itoa(len(payload)) + "\n")
			out.Write(payload)
			out.WriteByte('\n')
		}
		return out.Bytes(), 0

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
	if deleted, err := syncer.DeleteFromRouterSpool(context.Background(), "incoming", "GSM1.pre"); err == nil || deleted {
		t.Fatalf("expected error deleting spool while router endpoint disconnected, got deleted=%v err=%v", deleted, err)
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
	if deleted, err := syncer.DeleteFromRouterSpool(context.Background(), "outgoing", "dash_moved_out"); err != nil || !deleted {
		t.Fatalf("expected DeleteFromRouterSpool to remove moved outbound file, got deleted=%v err=%v", deleted, err)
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

func TestParserRejectsNonSMSAndIncompleteSpoolFiles(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)

	invalidCases := []struct {
		name     string
		spoolDir string
		basename string
		raw      string
	}{
		{
			name:     "empty file",
			spoolDir: "incoming",
			basename: "GMS1.empty",
			raw:      "",
		},
		{
			name:     "smstools3 concatenated PDU buffer",
			spoolDir: "incoming",
			basename: "GMS1-concatenated",
			raw:      "05 00 03 A1 03 01 07915892000000F0440BD023434D484B\n05 00 03 A1 03 02 07915892000000F0440BD023434D484B\n",
		},
		{
			name:     "lock file",
			spoolDir: "incoming",
			basename: "GMS1.jlJCAC.LOCK",
			raw:      "LOCKED\n",
		},
		{
			name:     "half-written headers without blank line",
			spoolDir: "incoming",
			basename: "GMS1.half",
			raw:      "From: #CMHKNotice\nSent: 26-11-28 07:17:12\nReceived: 26-11-28 07:17:26\nSlot: 1\n",
		},
		{
			name:     "blank line with no headers",
			spoolDir: "incoming",
			basename: "GMS1.nohdr",
			raw:      "not a header line\n\nbody",
		},
		{
			name:     "inbound missing timestamp headers",
			spoolDir: "incoming",
			basename: "GMS1.nots",
			raw:      "From: #CMHKNotice\nSlot: 1\nAlphabet: UTF-8\n\nHello",
		},
		{
			name:     "inbound missing sender and empty body",
			spoolDir: "incoming",
			basename: "GMS1.nosender_empty",
			raw:      "Received: 26-11-28 07:17:26\nSlot: 1\nAlphabet: UTF-8\n\n",
		},
		{
			name:     "inbound missing sender and router metadata",
			spoolDir: "incoming",
			basename: "GMS1.nosender_nometa",
			raw:      "Received: 26-11-28 07:17:26\n\nStray text",
		},
		{
			name:     "outbound missing To header",
			spoolDir: "outgoing",
			basename: "dash_bad",
			raw:      "Slot: 1\nAlphabet: UTF-8\n\nHello",
		},
		{
			name:     "declared positive Length with empty UTF-8 body",
			spoolDir: "incoming",
			basename: "GMS1.trunc0",
			raw:      "From: #CMHKNotice\nReceived: 26-11-28 07:17:26\nSlot: 1\nAlphabet: UTF-8\nLength: 5\n\n",
		},
		{
			name:     "declared positive Length with partial UTF-8 body",
			spoolDir: "incoming",
			basename: "GMS1.trunc_utf8",
			raw:      "From: #CMHKNotice\nReceived: 26-11-28 07:17:26\nSlot: 1\nAlphabet: UTF-8\nLength: 10\n\nhello",
		},
		{
			name:     "declared positive Length with partial multibyte UTF-8 body",
			spoolDir: "incoming",
			basename: "GMS1.trunc_utf8_mb",
			raw:      "From: #CMHKNotice\nReceived: 26-11-28 07:17:26\nSlot: 1\nAlphabet: UTF-8\nLength: 10\n\n你好世界测试",
		},
		{
			name:     "UTF-8 body cut inside multibyte character",
			spoolDir: "incoming",
			basename: "GMS1.split_utf8_char",
			raw:      "From: #CMHKNotice\nReceived: 26-11-28 07:17:26\nSlot: 1\nAlphabet: UTF-8\nLength: 1\n\n\xc3",
		},
		{
			name:     "declared positive Length with partial even-byte UCS2 body",
			spoolDir: "incoming",
			basename: "GMS1.trunc_ucs2",
			raw:      "From: #CMHKNotice\nReceived: 26-11-28 07:17:26\nSlot: 1\nAlphabet: UCS2\nCharset: UTF-16BE\nLength: 5\n\n\x00H\x00i",
		},
		{
			name:     "oversized UCS2 Length does not overflow int64",
			spoolDir: "incoming",
			basename: "GMS1.overflow_ucs2",
			raw:      "From: #CMHKNotice\nReceived: 26-11-28 07:17:26\nSlot: 1\nAlphabet: UCS2\nCharset: UTF-16BE\nLength: 4611686018427387904\n\n",
		},
		{
			name:     "out-of-range Length header fails closed",
			spoolDir: "incoming",
			basename: "GMS1.range_len",
			raw:      "From: #CMHKNotice\nReceived: 26-11-28 07:17:26\nSlot: 1\nAlphabet: UTF-8\nLength: 9223372036854775808\n\n",
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if parsed, err := ParseSpoolFile([]byte(tc.raw), tc.spoolDir, tc.basename, loc); err == nil {
				t.Fatalf("expected error for %s, got parsed=%+v", tc.name, parsed)
			}
		})
	}

	// Legitimate edge cases must still parse cleanly.
	if m, err := ParseSpoolFile([]byte("From: #CMHKNotice\nReceived: 26-11-28 07:17:26\nSlot: 1\nAlphabet: UTF-8\nLength: 19\n\nVotre solde est 15€"), "incoming", "GMS1.utf8_charlen", loc); err != nil {
		t.Fatalf("expected multibyte UTF-8 with rune-count Length to parse, got %v", err)
	} else if m.Body != "Votre solde est 15€" {
		t.Fatalf("unexpected parsed UTF-8 charlen body: %+v", m)
	}
	if m, err := ParseSpoolFile([]byte("From: #CMHKNotice\nReceived: 26-11-28 07:17:26\nSlot: 1\nAlphabet: UTF-8\nLength: 21\n\nVotre solde est 15€"), "incoming", "GMS1.utf8_bytelen", loc); err != nil {
		t.Fatalf("expected multibyte UTF-8 with byte-count Length to parse, got %v", err)
	} else if m.Body != "Votre solde est 15€" {
		t.Fatalf("unexpected parsed UTF-8 bytelen body: %+v", m)
	}
	if m, err := ParseSpoolFile([]byte("From: #CMHKNotice\nReceived: 26-11-28 07:17:26\nSlot: 1\nAlphabet: UTF-8\nLength: 0\n\n"), "incoming", "GMS1.emptybody", loc); err != nil {
		t.Fatalf("expected valid inbound SMS with empty body to parse, got %v", err)
	} else if m.Sender != "#CMHKNotice" || m.Body != "" {
		t.Fatalf("unexpected parsed empty-body inbound: %+v", m)
	}

	if m, err := ParseSpoolFile([]byte("From: \nReceived: 26-11-28 07:17:26\nSlot: 2\nBus: cpu\nAlphabet: UTF-8\n\nCarrier alert"), "incoming", "GMS2.anon", loc); err != nil {
		t.Fatalf("expected valid anonymous inbound SMS with body and metadata to parse, got %v", err)
	} else if m.Slot != 2 || m.Body != "Carrier alert" {
		t.Fatalf("unexpected parsed anonymous inbound: %+v", m)
	}

	if m, err := ParseSpoolFile([]byte("To: +15550100123\n\nhi"), "sent", "dash_ok", loc); err != nil {
		t.Fatalf("expected valid outbound SMS to parse, got %v", err)
	} else if m.Direction != "outbound" || m.Recipient != "+15550100123" || m.Body != "hi" {
		t.Fatalf("unexpected parsed outbound: %+v", m)
	}
}

func TestSyncerIgnoresConcatenatedLockTempAndInFlightSpoolFiles(t *testing.T) {
	fake := newFakeSpoolRouter("2026-11-28 07:17:27 +0800")
	host, port := fake.startSSH(t)

	dir := t.TempDir()
	vault, err := crypto.InitVault(dir, "sms-concat-test-key")
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.Open(dir, vault)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqlDB.Close() }()

	red := redact.NewRedactor()
	logger := redact.NewLogger(&bytes.Buffer{}, "debug", red)
	broker := events.NewBroker()
	credSvc := credentials.NewService(sqlDB, vault, red)
	c1, err := credSvc.Create(credentials.SaveRequest{
		Name:       "Router",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: host, Port: port, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := router.NewConnector(sqlDB, credSvc, broker, red, logger, router.DefaultConnectorConfig(60))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: c1.ID, Enabled: true}}); err != nil {
		t.Fatal(err)
	}

	store := NewStore(sqlDB)
	syncer := NewSyncer(store, conn, nil, broker, red, logger, 5*time.Second, 10*time.Minute)

	var freshMsgs []Message
	var staleMsgs []Message
	syncer.SetAutomationHooks(
		func(_ context.Context, m Message) { freshMsgs = append(freshMsgs, m) },
		func(_ context.Context, m Message) { staleMsgs = append(staleMsgs, m) },
	)

	// Complete initial onboarding backfill while spool is empty.
	if err := syncer.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Pass 1: multipart reassembly in flight (GMS1-concatenated, concat rewrite temp, .LOCK, .tmp,
	// 0-byte mkstemp, partial header write, and headers+\n\n with truncated body shorter than Length).
	fake.mu.Lock()
	fake.cmds = nil
	fake.files["incoming/GMS1-concatenated"] = []byte("05 00 03 A1 03 01 07915892000000F0440BD023434D484B\n")
	fake.files["incoming/GMS1-concatenated.Ab12Cd"] = []byte("05 00 03 A1 03 01 07915892000000F0440BD023434D484B\n")
	fake.files["incoming/GMS1.jlJCAC.LOCK"] = []byte("LOCKED\n")
	fake.files["incoming/stats.tmp"] = []byte("tmp\n")
	fake.files["incoming/GMS1.jlJCAC"] = []byte("")
	fake.files["incoming/GMS1.half"] = []byte("From: #CMHKNotice\nSent: 26-11-28 07:17:12\n")
	fake.files["incoming/GMS1.trunc"] = []byte("From: #CMHKNotice\nSent: 26-11-28 07:17:12\nReceived: 26-11-28 07:17:26\nSlot: 1\nAlphabet: UTF-8\nLength: 19\n\nTrunc")
	fake.mu.Unlock()

	if err := syncer.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	msgs, err := store.List(ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 0 {
		t.Fatalf("expected 0 messages during multipart/in-flight artifacts, got %+v", msgs)
	}
	if len(freshMsgs) != 0 || len(staleMsgs) != 0 {
		t.Fatalf("expected 0 automation hooks during in-flight artifacts, got fresh=%d stale=%d", len(freshMsgs), len(staleMsgs))
	}

	// Ensure ignored internal files and 0-byte files were not even fetched via cat.
	fake.mu.Lock()
	for _, cmd := range fake.cmds {
		if strings.HasPrefix(cmd, "cat ") {
			for _, forbidden := range []string{"GMS1-concatenated", ".LOCK", "stats.tmp", "GMS1.jlJCAC"} {
				if strings.Contains(cmd, forbidden) {
					t.Fatalf("did not expect SyncOnce to cat %s (cmd=%q)", forbidden, cmd)
				}
			}
		}
	}
	fake.mu.Unlock()

	// Deleting a legacy ghost record pointing at GMS1-concatenated must NOT unlink an active router concat buffer
	// and must report deleted=false.
	if deleted, err := syncer.DeleteFromRouterSpool(context.Background(), "incoming", "GMS1-concatenated"); err != nil || deleted {
		t.Fatalf("expected DeleteFromRouterSpool to skip internal file cleanly with deleted=false, got deleted=%v err=%v", deleted, err)
	}
	fake.mu.Lock()
	if _, stillPresent := fake.files["incoming/GMS1-concatenated"]; !stillPresent {
		t.Fatal("DeleteFromRouterSpool unexpectedly deleted active incoming/GMS1-concatenated")
	}
	// Pass 2: smsd finishes combining into GMS1.jlJCAC and unlinks concat/lock/tmp; GMS1.half and GMS1.trunc finish writing (same mtime, larger size).
	delete(fake.files, "incoming/GMS1-concatenated")
	delete(fake.files, "incoming/GMS1-concatenated.Ab12Cd")
	delete(fake.files, "incoming/GMS1.jlJCAC.LOCK")
	delete(fake.files, "incoming/stats.tmp")
	fake.files["incoming/GMS1.jlJCAC"] = []byte("From: #CMHKNotice\nFrom_TOA: D0 alphanumeric, unknown\nSent: 26-11-28 07:17:12\nReceived: 26-11-28 07:17:26\nModem: GMS1\nBus: cpu\nSlot: 1\nAlphabet: UTF-8\nCharset: UTF-8\nLength: 42\nUDH: no\n\nWelcome to use data roaming service! Ready")
	fake.files["incoming/GMS1.half"] = []byte("From: #CMHKNotice\nSent: 26-11-28 07:17:12\nReceived: 26-11-28 07:17:26\nSlot: 1\nAlphabet: UTF-8\n\nComplete after retry")
	fake.files["incoming/GMS1.trunc"] = []byte("From: #CMHKNotice\nSent: 26-11-28 07:17:12\nReceived: 26-11-28 07:17:26\nSlot: 1\nAlphabet: UTF-8\nLength: 19\n\nTruncated then full")
	fake.mu.Unlock()

	if err := syncer.SyncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	msgs, err = store.List(ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 3 {
		t.Fatalf("expected exactly 3 completed messages after reassembly, got %d: %+v", len(msgs), msgs)
	}
	if len(freshMsgs) != 3 {
		t.Fatalf("expected 3 fresh automation triggers for completed messages, got %d", len(freshMsgs))
	}
	for _, m := range msgs {
		if m.Sender != "#CMHKNotice" || m.Body == "" {
			t.Fatalf("unexpected ghost or malformed message ingested: %+v", m)
		}
	}

	// Verify HTTP DELETE /api/sms/{id}?delete_spool=true protects both internal files and shared basenames,
	// reporting accurate deleted_spool booleans.
	fake.mu.Lock()
	fake.files["storage/GMS1.jlJCAC"] = fake.files["incoming/GMS1.jlJCAC"]
	delete(fake.files, "incoming/GMS1.jlJCAC")
	fake.files["incoming/GMS1-concatenated"] = []byte("05 00 03 B2 02 01 0791...\n")
	fake.mu.Unlock()

	// Seed two legacy ghost rows: one with basename GMS1-concatenated, one sharing GMS1.jlJCAC with the real SMS.
	if _, _, err := store.UpsertInbound(Message{
		ID:            "legacy-ghost-concat",
		Direction:     "inbound",
		Slot:          1,
		Sender:        "",
		Body:          "",
		SpoolDir:      "incoming",
		SpoolBasename: "GMS1-concatenated",
		ContentHash:   "ghost-concat-hash",
		Status:        "received",
		ReceivedAt:    "2026-11-27T23:17:20Z",
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.UpsertInbound(Message{
		ID:            "legacy-ghost-shared",
		Direction:     "inbound",
		Slot:          1,
		Sender:        "",
		Body:          "",
		SpoolDir:      "incoming",
		SpoolBasename: "GMS1.jlJCAC",
		ContentHash:   "ghost-shared-hash",
		Status:        "received",
		ReceivedAt:    "2026-11-27T23:17:25Z",
	}); err != nil {
		t.Fatal(err)
	}

	h := NewHandler(store, syncer, nil)
	mux := http.NewServeMux()
	h.Register(mux)

	callDelete := func(id string) (int, map[string]any) {
		req := httptest.NewRequest(http.MethodDelete, "/api/sms/"+id+"?delete_spool=true", nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode delete response for %s: %v", id, err)
		}
		return rec.Code, out
	}

	// 1) Deleting legacy concat ghost must preserve router concat buffer and return deleted_spool: false.
	if code, body := callDelete("legacy-ghost-concat"); code != http.StatusOK || body["deleted_spool"] != false {
		t.Fatalf("expected 200 with deleted_spool=false for concat ghost, got %d %v", code, body)
	}
	fake.mu.Lock()
	if _, ok := fake.files["incoming/GMS1-concatenated"]; !ok {
		fake.mu.Unlock()
		t.Fatal("deleting legacy concat ghost unexpectedly removed active router concat buffer")
	}
	fake.mu.Unlock()

	// 2) Deleting legacy ghost sharing GMS1.jlJCAC must preserve router storage/GMS1.jlJCAC and return deleted_spool: false.
	if code, body := callDelete("legacy-ghost-shared"); code != http.StatusOK || body["deleted_spool"] != false {
		t.Fatalf("expected 200 with deleted_spool=false for shared-basename ghost, got %d %v", code, body)
	}
	fake.mu.Lock()
	if _, ok := fake.files["storage/GMS1.jlJCAC"]; !ok {
		fake.mu.Unlock()
		t.Fatal("deleting legacy shared-basename ghost unexpectedly deleted real router SMS storage/GMS1.jlJCAC")
	}
	fake.mu.Unlock()

	// 3) Deleting the sole remaining active GMS1.jlJCAC row with delete_spool=true removes storage/GMS1.jlJCAC and returns deleted_spool: true.
	var realID string
	for _, m := range msgs {
		if m.SpoolBasename == "GMS1.jlJCAC" {
			realID = m.ID
			break
		}
	}
	if realID == "" {
		t.Fatal("failed to locate real GMS1.jlJCAC message ID")
	}
	if code, body := callDelete(realID); code != http.StatusOK || body["deleted_spool"] != true {
		t.Fatalf("expected 200 with deleted_spool=true for sole real SMS, got %d %v", code, body)
	}
	fake.mu.Lock()
	if _, stillThere := fake.files["storage/GMS1.jlJCAC"]; stillThere {
		fake.mu.Unlock()
		t.Fatal("expected real router SMS storage/GMS1.jlJCAC to be deleted when sole active row deleted")
	}
	fake.mu.Unlock()

	// 4) Reverse deletion order: soft-delete real SMS locally (delete_spool=false), then delete legacy ghost sharing its basename
	// with delete_spool=true -> must still preserve the retained router spool file and return deleted_spool: false.
	fake.mu.Lock()
	fake.files["storage/GMS1.rev"] = []byte("From: #CMHKNotice\nReceived: 26-11-28 07:17:26\nSlot: 1\nAlphabet: UTF-8\n\nRetained on router")
	fake.mu.Unlock()
	if _, _, err := store.UpsertInbound(Message{
		ID:            "real-rev",
		Direction:     "inbound",
		Slot:          1,
		Sender:        "#CMHKNotice",
		Body:          "Retained on router",
		SpoolDir:      "storage",
		SpoolBasename: "GMS1.rev",
		ContentHash:   "real-rev-hash",
		Status:        "stored",
		ReceivedAt:    "2026-11-27T23:17:26Z",
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.UpsertInbound(Message{
		ID:            "ghost-rev",
		Direction:     "inbound",
		Slot:          1,
		Sender:        "",
		Body:          "",
		SpoolDir:      "incoming",
		SpoolBasename: "GMS1.rev",
		ContentHash:   "ghost-rev-hash",
		Status:        "received",
		ReceivedAt:    "2026-11-27T23:17:25Z",
	}); err != nil {
		t.Fatal(err)
	}
	localDelReq := httptest.NewRequest(http.MethodDelete, "/api/sms/real-rev?delete_spool=false", nil)
	localDelRec := httptest.NewRecorder()
	mux.ServeHTTP(localDelRec, localDelReq)
	if localDelRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on local soft-delete of real-rev, got %d", localDelRec.Code)
	}
	if code, body := callDelete("ghost-rev"); code != http.StatusOK || body["deleted_spool"] != false {
		t.Fatalf("expected 200 with deleted_spool=false when deleting ghost after local soft-delete of real SMS, got %d %v", code, body)
	}
	fake.mu.Lock()
	if _, ok := fake.files["storage/GMS1.rev"]; !ok {
		fake.mu.Unlock()
		t.Fatal("deleting ghost-rev unexpectedly removed retained router file storage/GMS1.rev")
	}
	fake.mu.Unlock()

	// 5) Deleting a sole active row with delete_spool=true when the file is already absent on the router reports deleted_spool: false.
	if _, _, err := store.UpsertInbound(Message{
		ID:            "real-absent",
		Direction:     "inbound",
		Slot:          1,
		Sender:        "#CMHKNotice",
		Body:          "Already removed on router",
		SpoolDir:      "storage",
		SpoolBasename: "GMS1.alreadygone",
		ContentHash:   "absent-hash",
		Status:        "stored",
		ReceivedAt:    "2026-11-27T23:17:27Z",
	}); err != nil {
		t.Fatal(err)
	}
	if code, body := callDelete("real-absent"); code != http.StatusOK || body["deleted_spool"] != false {
		t.Fatalf("expected 200 with deleted_spool=false when router spool file is already absent, got %d %v", code, body)
	}

	// 6) Two active non-ghost rows sharing a basename directly exercise HasOtherActiveWithBasename:
	// deleting the first with delete_spool=true preserves the router file (deleted_spool: false),
	// and deleting the second removes it (deleted_spool: true).
	fake.mu.Lock()
	fake.files["storage/GMS1.dup"] = []byte("From: #CMHKNotice\nReceived: 26-11-28 07:17:26\nSlot: 1\nAlphabet: UTF-8\n\nFull message")
	fake.mu.Unlock()
	for _, rec := range []Message{
		{ID: "dup-1", Direction: "inbound", Slot: 1, Sender: "#CMHKNotice", Body: "Trunc", SpoolDir: "storage", SpoolBasename: "GMS1.dup", ContentHash: "dup-h1", Status: "stored", ReceivedAt: "2026-11-27T23:17:26Z"},
		{ID: "dup-2", Direction: "inbound", Slot: 1, Sender: "#CMHKNotice", Body: "Full message", SpoolDir: "storage", SpoolBasename: "GMS1.dup", ContentHash: "dup-h2", Status: "stored", ReceivedAt: "2026-11-27T23:17:27Z"},
	} {
		if _, _, err := store.UpsertInbound(rec); err != nil {
			t.Fatal(err)
		}
	}
	if code, body := callDelete("dup-1"); code != http.StatusOK || body["deleted_spool"] != false {
		t.Fatalf("expected 200 with deleted_spool=false when another active non-ghost row shares basename, got %d %v", code, body)
	}
	fake.mu.Lock()
	if _, ok := fake.files["storage/GMS1.dup"]; !ok {
		fake.mu.Unlock()
		t.Fatal("deleting dup-1 unexpectedly removed shared router file storage/GMS1.dup")
	}
	fake.mu.Unlock()
	if code, body := callDelete("dup-2"); code != http.StatusOK || body["deleted_spool"] != true {
		t.Fatalf("expected 200 with deleted_spool=true when deleting final active row for GMS1.dup, got %d %v", code, body)
	}
	fake.mu.Lock()
	if _, stillThere := fake.files["storage/GMS1.dup"]; stillThere {
		fake.mu.Unlock()
		t.Fatal("expected storage/GMS1.dup to be removed after deleting final active row")
	}
	fake.mu.Unlock()

	// 7) Deleting the real SMS FIRST with delete_spool=true while a legacy ghost shares its basename
	// removes the router file immediately (legacy ghosts do not block real SMS removal), and
	// deleting the ghost afterward reports deleted_spool: false.
	fake.mu.Lock()
	fake.files["storage/GMS1.realFirst"] = []byte("From: #CMHKNotice\nReceived: 26-11-28 07:17:26\nSlot: 1\nAlphabet: UTF-8\n\nReal first")
	fake.mu.Unlock()
	if _, _, err := store.UpsertInbound(Message{
		ID: "real-first", Direction: "inbound", Slot: 1, Sender: "#CMHKNotice", Body: "Real first",
		SpoolDir: "storage", SpoolBasename: "GMS1.realFirst", ContentHash: "rf-1", Status: "stored", ReceivedAt: "2026-11-27T23:17:28Z",
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.UpsertInbound(Message{
		ID: "ghost-after", Direction: "inbound", Slot: 1, Sender: "", Body: "",
		SpoolDir: "incoming", SpoolBasename: "GMS1.realFirst", ContentHash: "rf-ghost", Status: "received", ReceivedAt: "2026-11-27T23:17:27Z",
	}); err != nil {
		t.Fatal(err)
	}
	if code, body := callDelete("real-first"); code != http.StatusOK || body["deleted_spool"] != true {
		t.Fatalf("expected 200 with deleted_spool=true when deleting real SMS first while ghost coexists, got %d %v", code, body)
	}
	fake.mu.Lock()
	if _, stillThere := fake.files["storage/GMS1.realFirst"]; stillThere {
		fake.mu.Unlock()
		t.Fatal("expected storage/GMS1.realFirst to be removed when real SMS deleted first")
	}
	fake.mu.Unlock()
	if code, body := callDelete("ghost-after"); code != http.StatusOK || body["deleted_spool"] != false {
		t.Fatalf("expected 200 with deleted_spool=false when deleting leftover ghost afterward, got %d %v", code, body)
	}
}

func TestSenderWaitForDelivery(t *testing.T) {
	dir := t.TempDir()
	vault, err := crypto.InitVault(dir, "wait-delivery-key")
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.Open(dir, vault)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqlDB.Close() }()

	fake := newFakeSpoolRouter("2026-12-11 10:00:00 +0800")
	host, port := fake.startSSH(t)

	red := redact.NewRedactor()
	logger := redact.NewLogger(&bytes.Buffer{}, "debug", red)
	broker := events.NewBroker()
	credSvc := credentials.NewService(sqlDB, vault, red)
	c1, err := credSvc.Create(credentials.SaveRequest{
		Name:       "Router",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: host, Port: port, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := router.NewConnector(sqlDB, credSvc, broker, red, logger, router.DefaultConnectorConfig(5))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: c1.ID, Enabled: true}}); err != nil {
		t.Fatal(err)
	}

	store := NewStore(sqlDB)
	sender := NewSender(store, conn, nil, broker, red, nil)
	sender.SetDeliveryWaitConfig(10*time.Millisecond, 250*time.Millisecond)

	// 1. outgoing -> checked -> sent updates DB status to "sent"
	msgSent, err := sender.Send(context.Background(), SendRequest{Slot: 2, Recipient: "+15550101234", Body: "BAYDATA"})
	if err != nil {
		t.Fatal(err)
	}
	probes := 0
	fake.mu.Lock()
	fake.onWaitProbe = func(base string) {
		if base != msgSent.SpoolBasename {
			return
		}
		probes++
		if probes == 2 {
			raw := fake.files["outgoing/"+base]
			delete(fake.files, "outgoing/"+base)
			fake.files["checked/"+base] = raw
		} else if probes == 3 {
			raw := fake.files["checked/"+base]
			delete(fake.files, "checked/"+base)
			fake.files["sent/"+base] = raw
		}
	}
	fake.mu.Unlock()

	if err := sender.WaitForDelivery(context.Background(), msgSent.ID, msgSent.SpoolBasename, 0); err != nil {
		t.Fatalf("expected sent delivery confirmation, got err=%v", err)
	}
	gotSent, err := store.Get(msgSent.ID)
	if err != nil || gotSent.Status != "sent" || gotSent.SpoolDir != "sent" {
		t.Fatalf("expected DB updated to sent/sent, got err=%v msg=%+v", err, gotSent)
	}

	// 2. outgoing -> failed returns ErrOutboundDeliveryFailed and updates DB status to "failed"
	msgFail, err := sender.Send(context.Background(), SendRequest{Slot: 2, Recipient: "+15550101234", Body: "BAYDATA"})
	if err != nil {
		t.Fatal(err)
	}
	failProbes := 0
	fake.mu.Lock()
	fake.onWaitProbe = func(base string) {
		if base != msgFail.SpoolBasename {
			return
		}
		failProbes++
		if failProbes == 2 {
			raw := fake.files["outgoing/"+base]
			delete(fake.files, "outgoing/"+base)
			fake.files["failed/"+base] = raw
		}
	}
	fake.mu.Unlock()

	err = sender.WaitForDelivery(context.Background(), msgFail.ID, msgFail.SpoolBasename, 0)
	if !errors.Is(err, ErrOutboundDeliveryFailed) {
		t.Fatalf("expected ErrOutboundDeliveryFailed, got %v", err)
	}
	gotFail, err := store.Get(msgFail.ID)
	if err != nil || gotFail.Status != "failed" || gotFail.SpoolDir != "failed" {
		t.Fatalf("expected DB updated to failed/failed, got err=%v msg=%+v", err, gotFail)
	}

	// 3. Stuck in outgoing/ past deadline returns ErrOutboundDeliveryTimeout
	msgTimeout, err := sender.Send(context.Background(), SendRequest{Slot: 2, Recipient: "+15550101234", Body: "BAYDATA"})
	if err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	fake.onWaitProbe = nil
	fake.mu.Unlock()

	err = sender.WaitForDelivery(context.Background(), msgTimeout.ID, msgTimeout.SpoolBasename, 60*time.Millisecond)
	if !errors.Is(err, ErrOutboundDeliveryTimeout) {
		t.Fatalf("expected ErrOutboundDeliveryTimeout, got %v", err)
	}
	if !conn.IsConnected() {
		t.Fatalf("expected SSH connector to stay healthy/connected after WaitForDelivery timeout (no DeadlineExceeded failover)")
	}

	// 4. Two transient "missing" probes followed by "sent" must succeed without fabricating a failure
	msgTransient, err := sender.Send(context.Background(), SendRequest{Slot: 2, Recipient: "+15550101234", Body: "BAYDATA"})
	if err != nil {
		t.Fatal(err)
	}
	var savedRaw []byte
	missingProbes := 0
	fake.mu.Lock()
	savedRaw = fake.files["outgoing/"+msgTransient.SpoolBasename]
	delete(fake.files, "outgoing/"+msgTransient.SpoolBasename)
	fake.onWaitProbe = func(base string) {
		if base != msgTransient.SpoolBasename {
			return
		}
		missingProbes++
		if missingProbes == 3 {
			fake.files["sent/"+base] = savedRaw
		}
	}
	fake.mu.Unlock()

	if err := sender.WaitForDelivery(context.Background(), msgTransient.ID, msgTransient.SpoolBasename, 250*time.Millisecond); err != nil {
		t.Fatalf("expected transient missing -> sent to succeed, got %v", err)
	}
	gotTransient, err := store.Get(msgTransient.ID)
	if err != nil || gotTransient.Status != "sent" {
		t.Fatalf("expected DB status sent after transient missing, got err=%v msg=%+v", err, gotTransient)
	}
}

func TestParseSpoolFileSlotProvenance(t *testing.T) {
	loc := time.UTC
	mExplicit, err := ParseSpoolFile([]byte("From: +15550100123\nReceived: 26-12-11 10:00:00\nSlot: 2\nAlphabet: UTF-8\n\nHi"), "incoming", "GMS2.1", loc)
	if err != nil {
		t.Fatal(err)
	}
	if mExplicit.Slot != 2 || mExplicit.SlotUnverified {
		t.Fatalf("expected verified Slot 2, got slot=%d unverified=%v", mExplicit.Slot, mExplicit.SlotUnverified)
	}

	mModem, err := ParseSpoolFile([]byte("From: +15550100123\nReceived: 26-12-11 10:00:00\nModem: GMS2\nAlphabet: UTF-8\n\nHi"), "incoming", "GMS2.2", loc)
	if err != nil {
		t.Fatal(err)
	}
	if mModem.Slot != 2 || mModem.SlotUnverified {
		t.Fatalf("expected verified Slot 2 from Modem: GMS2, got slot=%d unverified=%v", mModem.Slot, mModem.SlotUnverified)
	}

	mUnknown, err := ParseSpoolFile([]byte("From: +15550100123\nReceived: 26-12-11 10:00:00\nAlphabet: UTF-8\n\nHi"), "incoming", "unknown.1", loc)
	if err != nil {
		t.Fatal(err)
	}
	if mUnknown.Slot != 1 || !mUnknown.SlotUnverified {
		t.Fatalf("expected Slot=1 with SlotUnverified=true when Slot/Modem absent, got slot=%d unverified=%v", mUnknown.Slot, mUnknown.SlotUnverified)
	}
}

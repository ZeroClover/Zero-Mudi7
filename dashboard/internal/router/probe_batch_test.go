package router

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zero-mudi7/dashboard/internal/credentials"
)

func setupProbeBatchConnector(t *testing.T, beh *mockSSHBehavior) (*Connector, *[]string, *sync.Mutex) {
	t.Helper()
	var mu sync.Mutex
	var cmds []string
	origExec := beh.execFull
	beh.execFull = func(cmd string, stdin io.Reader, stdout, stderr io.Writer) uint32 {
		mu.Lock()
		cmds = append(cmds, cmd)
		mu.Unlock()
		if cmd == "true" {
			return 0
		}
		if cmd == "echo alive" {
			_, _ = stdout.Write([]byte("alive\n"))
			return 0
		}
		if origExec != nil {
			return origExec(cmd, stdin, stdout, stderr)
		}
		return 0
	}

	host, port := startMockSSH(t, beh, "root", "pw")
	credSvc, conn, _, _ := setupRouterTestEnv(t, DefaultConnectorConfig(10))
	cred, err := credSvc.Create(credentials.SaveRequest{
		Name:       "Mudi7-Batch",
		Type:       credentials.TypeSSH,
		SSHConfig:  &credentials.SSHConfig{Host: host, Port: port, Username: "root", Shell: "sh"},
		SSHSecrets: &credentials.SSHSecretsInput{Password: &credentials.SecretInput{Mode: credentials.ModeReplace, Value: "pw"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.SetEndpoints(context.Background(), []EndpointInput{{CredentialID: cred.ID, Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	return conn, &cmds, &mu
}

func TestRunProbeBatchStdinOnlyOutputCapAndNonRetry(t *testing.T) {
	var sawStdin strings.Builder
	var mu sync.Mutex

	beh := &mockSSHBehavior{}
	beh.accepting.Store(true)
	beh.execFull = func(cmd string, stdin io.Reader, stdout, stderr io.Writer) uint32 {
		if cmd != "sh -s" {
			t.Errorf("expected bare 'sh -s' command, got %q", cmd)
		}
		b, _ := io.ReadAll(stdin)
		mu.Lock()
		sawStdin.Reset()
		sawStdin.Write(b)
		mu.Unlock()
		_, _ = stderr.Write([]byte("noisy stderr ignored\n"))
		if strings.Contains(string(b), "OVERFLOW") {
			_, _ = stdout.Write(bytes.Repeat([]byte("A"), 70*1024))
			return 0
		}
		if strings.Contains(string(b), "NONZERO") {
			_, _ = stdout.Write([]byte("META|1|true|rmnet_data0|10.0.0.2||10.0.0.1|\nPROBE|0|fail|timeout|5000|0||\n"))
			return 1
		}
		_, _ = stdout.Write([]byte("META|1|true|rmnet_data0|10.0.0.2||10.0.0.1|\nPROBE|0|pass|ok|12|204||\n"))
		return 0
	}

	conn, cmds, cmdsMu := setupProbeBatchConnector(t, beh)
	script := "echo 'SECRET_IN_STDIN'\n"
	res, err := conn.RunProbeBatch(context.Background(), script, 3*time.Second, DefaultProbeBatchOutputBytes)
	if err != nil {
		t.Fatalf("RunProbeBatch failed: %v", err)
	}
	if res.Truncated || !strings.Contains(string(res.Stdout), "PROBE|0|pass|ok|12|204||") {
		t.Fatalf("unexpected stdout: %q truncated=%v", string(res.Stdout), res.Truncated)
	}
	mu.Lock()
	gotStdin := sawStdin.String()
	mu.Unlock()
	if gotStdin != script {
		t.Fatalf("expected exact script on stdin, got %q", gotStdin)
	}
	cmdsMu.Lock()
	for _, c := range *cmds {
		if strings.Contains(c, "SECRET_IN_STDIN") {
			cmdsMu.Unlock()
			t.Fatalf("script leaked into SSH argv: %q", c)
		}
	}
	cmdsMu.Unlock()

	// Non-zero exit preserves healthy SSH session
	resNZ, err := conn.RunProbeBatch(context.Background(), "# NONZERO\n", 3*time.Second, DefaultProbeBatchOutputBytes)
	if err != nil {
		t.Fatalf("expected non-zero script exit not to return transport error, got %v", err)
	}
	if !strings.Contains(string(resNZ.Stdout), "PROBE|0|fail|timeout") || !conn.IsConnected() {
		t.Fatalf("expected stdout preserved and SSH still connected, got %+v connected=%v", resNZ, conn.IsConnected())
	}

	// Output cap truncates cleanly at 64 KiB
	resCap, err := conn.RunProbeBatch(context.Background(), "# OVERFLOW\n", 3*time.Second, DefaultProbeBatchOutputBytes)
	if err != nil {
		t.Fatalf("overflow RunProbeBatch failed: %v", err)
	}
	if !resCap.Truncated || len(resCap.Stdout) != DefaultProbeBatchOutputBytes {
		t.Fatalf("expected truncated 64 KiB output, got len=%d truncated=%v", len(resCap.Stdout), resCap.Truncated)
	}
}

func TestRunProbeBatchTransportDeadlineTriggersFailoverOnceWithoutRetry(t *testing.T) {
	var batchCalls atomic.Int32
	beh := &mockSSHBehavior{}
	beh.accepting.Store(true)
	beh.execFull = func(cmd string, _ io.Reader, _ io.Writer, _ io.Writer) uint32 {
		if cmd == "sh -s" {
			batchCalls.Add(1)
			time.Sleep(500 * time.Millisecond)
		}
		return 0
	}

	conn, _, _ := setupProbeBatchConnector(t, beh)
	conn.probeCloseGrace = 20 * time.Millisecond

	_, err := conn.RunProbeBatch(context.Background(), "sleep 5\n", 80*time.Millisecond, DefaultProbeBatchOutputBytes)
	if !errors.Is(err, ErrProbeTransport) {
		t.Fatalf("expected ErrProbeTransport on deadline expiry, got %v", err)
	}
	if batchCalls.Load() != 1 {
		t.Fatalf("expected non-retried RunProbeBatch (1 call), got %d", batchCalls.Load())
	}
}

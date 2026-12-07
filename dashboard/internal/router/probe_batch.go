package router

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"zero-mudi7/dashboard/internal/common"
)

const (
	// DefaultProbeBatchOutputBytes caps captured stdout from a router monitor probe batch.
	DefaultProbeBatchOutputBytes = 64 * 1024
)

// ErrProbeTransport indicates an SSH transport/session failure (as opposed to non-zero probe script exit).
var ErrProbeTransport = errors.New("router probe transport error")

// ProbeBatchResult holds stdout captured from a single non-retried router probe batch execution.
type ProbeBatchResult struct {
	Stdout    []byte
	Truncated bool
}

func (c *Connector) triggerAsyncFailover(epID string, err error) {
	c.markEndpointUnhealthy(epID, err)
	if !c.closed.Load() {
		go func() {
			failCtx, failCancel := context.WithTimeout(context.Background(), c.cfg.DialTimeout)
			defer failCancel()
			c.failoverFrom(failCtx, epID)
		}()
	}
}

// runBoundedProbeSession executes one non-retried SSH session under a strict deadline with
// cancellation isolation, close-grace waiting, and async failover on dead transports.
func runBoundedProbeSession[T any](
	c *Connector,
	ctx context.Context,
	deadline time.Duration,
	failoverOnGraceExit bool,
	execFn func(sess *ssh.Session) (T, error),
) (T, error) {
	var zero T
	if c == nil || c.closed.Load() {
		return zero, ErrNoRouterEndpoint
	}
	mc := c.acquireActiveConn()
	if mc == nil {
		return zero, ErrNoRouterEndpoint
	}

	closeGrace := c.probeCloseGrace
	if closeGrace <= 0 {
		closeGrace = DefaultProbeCloseGrace
	}

	probeDeadline := time.Now().Add(deadline)
	probeCtx, cancel := context.WithDeadline(ctx, probeDeadline)
	defer cancel()

	var (
		sessMu          sync.Mutex
		activeSess      *ssh.Session
		cancelRequested bool
	)

	triggerAsyncCancel := func() {
		sessMu.Lock()
		cancelRequested = true
		s := activeSess
		sessMu.Unlock()
		if s != nil {
			go func(sess *ssh.Session) {
				_ = sess.Signal(ssh.SIGTERM)
				_ = sess.Close()
			}(s)
		}
	}

	type outcome struct {
		val          T
		transportErr error
	}
	doneCh := make(chan outcome, 1)

	go func() {
		defer mc.release()
		var out outcome
		defer func() { doneCh <- out }()

		if mc.client == nil {
			out.transportErr = ErrNoRouterEndpoint
			return
		}
		sess, err := mc.client.NewSession()
		if err != nil {
			out.transportErr = fmt.Errorf("%w: new session: %v", ErrProbeTransport, err)
			return
		}

		sessMu.Lock()
		alreadyCanceled := cancelRequested
		if !alreadyCanceled {
			activeSess = sess
		}
		sessMu.Unlock()

		if alreadyCanceled {
			go func(s *ssh.Session) { _ = s.Close() }(sess)
			return
		}

		defer func() {
			sessMu.Lock()
			if activeSess == sess {
				activeSess = nil
			}
			sessMu.Unlock()
			_ = sess.Close()
		}()

		out.val, out.transportErr = execFn(sess)
	}()

	epID := mc.endpointID
	select {
	case out := <-doneCh:
		if out.transportErr != nil {
			if ctx.Err() != nil {
				return zero, ctx.Err()
			}
			if errors.Is(out.transportErr, ErrProbeTransport) {
				c.triggerAsyncFailover(epID, out.transportErr)
			}
			return zero, out.transportErr
		}
		return out.val, nil

	case <-probeCtx.Done():
		triggerAsyncCancel()

		if errors.Is(probeCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			timer := time.NewTimer(closeGrace)
			exitedCleanly := false
			select {
			case <-doneCh:
				timer.Stop()
				exitedCleanly = true
			case <-timer.C:
				mc.forceClose()
			}
			if !exitedCleanly || failoverOnGraceExit {
				err := fmt.Errorf("%w: %v", ErrProbeTransport, probeCtx.Err())
				c.triggerAsyncFailover(epID, err)
				return zero, err
			}
			return zero, probeCtx.Err()
		}

		remaining := time.Until(probeDeadline) + closeGrace
		if remaining < closeGrace {
			remaining = closeGrace
		}
		go func(m *managedConn, wait time.Duration) {
			timer := time.NewTimer(wait)
			defer timer.Stop()
			select {
			case <-doneCh:
				return
			case <-timer.C:
				m.forceClose()
			}
		}(mc, remaining)
		return zero, ctx.Err()
	}
}

// RunProbeBatch executes a self-contained POSIX sh script over the active router SSH connection
// as a single non-retried exec session with a strict deadline and bounded stdout capture.
// It never dials replacement paths synchronously and tears down the shared SSH transport
// only when the session fails to exit cleanly past its deadline.
func (c *Connector) RunProbeBatch(
	ctx context.Context,
	script string,
	deadline time.Duration,
	maxOutputBytes int,
) (ProbeBatchResult, error) {
	if deadline <= 0 {
		deadline = c.probeSSHDeadline
		if deadline <= 0 {
			deadline = DefaultProbeSSHDeadline
		}
	}
	if maxOutputBytes <= 0 {
		maxOutputBytes = DefaultProbeBatchOutputBytes
	}

	return runBoundedProbeSession(c, ctx, deadline, true, func(sess *ssh.Session) (ProbeBatchResult, error) {
		outBuf := common.NewCappedBuffer(maxOutputBytes)
		sess.Stdin = strings.NewReader(script)
		sess.Stdout = outBuf
		sess.Stderr = io.Discard

		if err := sess.Start("sh -s"); err != nil {
			return ProbeBatchResult{}, fmt.Errorf("%w: start sh -s: %v", ErrProbeTransport, err)
		}

		waitErr := sess.Wait()
		snap, total := outBuf.Snapshot()
		if waitErr == nil {
			return ProbeBatchResult{Stdout: snap, Truncated: total > maxOutputBytes}, nil
		}
		var exitErr *ssh.ExitError
		if errors.As(waitErr, &exitErr) {
			// Non-zero exit from script/probes does NOT implicate SSH transport health.
			return ProbeBatchResult{Stdout: snap, Truncated: total > maxOutputBytes}, nil
		}
		return ProbeBatchResult{}, fmt.Errorf("%w: %v", ErrProbeTransport, waitErr)
	})
}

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
)

const DefaultProbeBatchOutputBytes = 64 * 1024

// ErrProbeTransport indicates an SSH transport failure or SSH deadline expiry during RunProbeBatch.
var ErrProbeTransport = errors.New("router probe ssh transport failed")

// ProbeBatchResult holds stdout captured from a single stdin-driven router probe batch.
type ProbeBatchResult struct {
	Stdout    []byte
	Truncated bool
}

// RunProbeBatch runs script via bare `sh -s` over stdin on the currently active SSH connection.
// It never retries across failover and never tears down healthy SSH sessions on script exit codes;
// only SSH session setup/transport errors or deadline expiry return ErrProbeTransport / ErrNoRouterEndpoint
// and trigger asynchronous path failover.
func (c *Connector) RunProbeBatch(
	ctx context.Context,
	script string,
	deadline time.Duration,
	maxOutputBytes int,
) (ProbeBatchResult, error) {
	if c == nil {
		return ProbeBatchResult{}, ErrNoRouterEndpoint
	}
	mc := c.acquireActiveConn()
	if mc == nil {
		return ProbeBatchResult{}, ErrNoRouterEndpoint
	}

	if deadline <= 0 {
		deadline = c.probeSSHDeadline
		if deadline <= 0 {
			deadline = DefaultProbeSSHDeadline
		}
	}
	if maxOutputBytes <= 0 {
		maxOutputBytes = DefaultProbeBatchOutputBytes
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

	type batchOutcome struct {
		res          ProbeBatchResult
		transportErr error
	}
	doneCh := make(chan batchOutcome, 1)

	go func() {
		defer mc.release()
		var out batchOutcome
		defer func() {
			doneCh <- out
		}()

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

		outBuf := &cappedBuffer{limit: maxOutputBytes}
		sess.Stdin = strings.NewReader(script)
		sess.Stdout = outBuf
		sess.Stderr = io.Discard

		if err := sess.Start("sh -s"); err != nil {
			out.transportErr = fmt.Errorf("%w: start sh -s: %v", ErrProbeTransport, err)
			return
		}

		waitErr := sess.Wait()
		snap, total := outBuf.Snapshot()
		if waitErr == nil {
			out.res = ProbeBatchResult{
				Stdout:    snap,
				Truncated: total > maxOutputBytes,
			}
			return
		}
		var exitErr *ssh.ExitError
		if errors.As(waitErr, &exitErr) {
			// Non-zero exit from script/probes does NOT implicate SSH transport health.
			out.res = ProbeBatchResult{
				Stdout:    snap,
				Truncated: total > maxOutputBytes,
			}
			return
		}
		out.transportErr = fmt.Errorf("%w: %v", ErrProbeTransport, waitErr)
	}()

	epID := mc.endpointID
	select {
	case out := <-doneCh:
		if out.transportErr != nil {
			if ctx.Err() != nil {
				return ProbeBatchResult{}, ctx.Err()
			}
			if errors.Is(out.transportErr, ErrProbeTransport) {
				c.markEndpointUnhealthy(epID, out.transportErr)
				if !c.closed.Load() {
					go func() {
						failCtx, failCancel := context.WithTimeout(context.Background(), c.cfg.DialTimeout)
						defer failCancel()
						c.failoverFrom(failCtx, epID)
					}()
				}
			}
			return ProbeBatchResult{}, out.transportErr
		}
		return out.res, nil

	case <-probeCtx.Done():
		triggerAsyncCancel()

		if errors.Is(probeCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			timer := time.NewTimer(closeGrace)
			select {
			case <-doneCh:
				timer.Stop()
			case <-timer.C:
				mc.forceClose()
			}
			err := fmt.Errorf("%w: %v", ErrProbeTransport, probeCtx.Err())
			c.markEndpointUnhealthy(epID, err)
			if !c.closed.Load() {
				go func() {
					failCtx, failCancel := context.WithTimeout(context.Background(), c.cfg.DialTimeout)
					defer failCancel()
					c.failoverFrom(failCtx, epID)
				}()
			}
			return ProbeBatchResult{}, err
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
		return ProbeBatchResult{}, ctx.Err()
	}
}

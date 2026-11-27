package router

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	// MaxProbeHeaderBytes is the cumulative header cap (leading non-101 1xx + final block) enforced on both executors.
	MaxProbeHeaderBytes = 64 * 1024
	// MaxProbeBodyBytes is the raw wire and decoded body capture cap enforced independently of header size on both executors.
	MaxProbeBodyBytes = 64 * 1024

	DefaultProbeHTTPTimeout = 10 * time.Second
	DefaultProbeSSHDeadline = 15 * time.Second
	DefaultProbeCloseGrace  = 500 * time.Millisecond

	defaultRouterProbeCmd = "/usr/bin/timeout 12 /usr/bin/curl -s -i --max-time 10 -K -"
)

var errHeaderLimitExceeded = errors.New("http probe response headers exceeded 64 KiB limit")

// HTTPProbeRequest describes an active HTTP probe request shared by router and device executors.
type HTTPProbeRequest struct {
	Method        string
	URL           string
	Headers       map[string]string
	SecretHeaders map[string]string
	AuthType      string // none | bearer | basic | header
	Token         string
	BasicUser     string
	BasicPass     string
	Body          string
}

// HTTPProbeResult holds the status code and capped response body of an active HTTP probe.
// On any transport, timeout, header-overflow, or corrupt-gzip failure, StatusCode is 0 and Body is "".
type HTTPProbeResult struct {
	StatusCode int
	Body       string
}

var defaultDeviceProbeClient = newDeviceProbeClient(DefaultProbeHTTPTimeout)

func newDeviceProbeClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = DefaultProbeHTTPTimeout
	}
	return &http.Client{
		Transport: &http.Transport{
			MaxResponseHeaderBytes: MaxProbeHeaderBytes,
			DisableCompression:     true,
		},
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// RunDeviceHTTPProbe executes an active HTTP probe locally from the dashboard container/device
// with identical redirect, compression, timeout, cumulative 64 KiB header cap, and independent 64 KiB body cap
// semantics to Connector.RunHTTPProbe.
func RunDeviceHTTPProbe(ctx context.Context, req HTTPProbeRequest) HTTPProbeResult {
	return runDeviceHTTPProbeWithClient(ctx, req, defaultDeviceProbeClient)
}

func runDeviceHTTPProbeWithClient(ctx context.Context, req HTTPProbeRequest, client *http.Client) HTTPProbeResult {
	method, headers, err := normalizeProbeRequest(req)
	if err != nil {
		return HTTPProbeResult{}
	}

	var bodyReader io.Reader
	if method != http.MethodGet {
		bodyReader = strings.NewReader(req.Body)
	}

	httpReq, err := http.NewRequestWithContext(ctx, method, strings.TrimSpace(req.URL), bodyReader)
	if err != nil {
		return HTTPProbeResult{}
	}
	if method != http.MethodGet {
		httpReq.ContentLength = int64(len(req.Body))
	}
	for _, h := range headers {
		if strings.EqualFold(h.key, "Host") {
			httpReq.Host = h.val
			continue
		}
		httpReq.Header.Set(h.key, h.val)
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		return HTTPProbeResult{}
	}
	defer func() { _ = resp.Body.Close() }()

	body, _, bodyErr := ReadProbeBody(resp.Body, resp.Header.Get("Content-Encoding"))
	_ = resp.Body.Close()
	if bodyErr != nil {
		return HTTPProbeResult{}
	}
	if resp.StatusCode <= 0 {
		return HTTPProbeResult{}
	}
	return HTTPProbeResult{
		StatusCode: resp.StatusCode,
		Body:       body,
	}
}

// RunHTTPProbe executes a single-delivery, secret-safe active HTTP probe on the Mudi 7 router
// over the currently active SSH connection using stdin-piped curl config.
// Never retries across failover; never tears down the shared SSH link on slow HTTP targets;
// fails over dead/blackholed SSH transports asynchronously after the bounded probe SSH deadline.
func (c *Connector) RunHTTPProbe(ctx context.Context, req HTTPProbeRequest) HTTPProbeResult {
	curlCfg, err := buildCurlProbeConfig(req)
	if err != nil {
		return HTTPProbeResult{}
	}

	mc := c.acquireActiveConn()
	if mc == nil {
		return HTTPProbeResult{}
	}

	sshDeadline := c.probeSSHDeadline
	if sshDeadline <= 0 {
		sshDeadline = DefaultProbeSSHDeadline
	}
	closeGrace := c.probeCloseGrace
	if closeGrace <= 0 {
		closeGrace = DefaultProbeCloseGrace
	}
	execCmd := c.probeExecCmd
	if execCmd == "" {
		execCmd = defaultRouterProbeCmd
	}

	probeDeadline := time.Now().Add(sshDeadline)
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

	doneCh := make(chan HTTPProbeResult, 1)
	go func() {
		defer mc.release()
		res := HTTPProbeResult{}
		defer func() {
			doneCh <- res
		}()

		if mc.client == nil {
			return
		}
		sess, err := mc.client.NewSession()
		if err != nil {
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

		sess.Stdin = strings.NewReader(curlCfg)
		sess.Stderr = io.Discard
		stdoutPipe, err := sess.StdoutPipe()
		if err != nil {
			return
		}
		if err := sess.Start(execCmd); err != nil {
			return
		}

		br := bufio.NewReaderSize(stdoutPipe, 4096)
		status, contentEncoding, hdrErr := parseHTTPResponseHeaders(br)
		if hdrErr != nil || status <= 0 {
			_ = sess.Signal(ssh.SIGTERM)
			_ = sess.Close()
			return
		}

		body, capReached, bodyErr := ReadProbeBody(br, contentEncoding)
		if bodyErr != nil {
			_ = sess.Signal(ssh.SIGTERM)
			_ = sess.Close()
			return
		}

		if capReached {
			// Early stop: close only this SSH session channel (never mc.forceClose)
			// so remote curl receives SIGPIPE and cancels upstream transfers promptly.
			_ = sess.Signal(ssh.SIGTERM)
			_ = sess.Close()
			res = HTTPProbeResult{StatusCode: status, Body: body}
			return
		}

		if waitErr := sess.Wait(); waitErr == nil && status > 0 {
			res = HTTPProbeResult{StatusCode: status, Body: body}
		}
	}()

	epID := mc.endpointID
	select {
	case res := <-doneCh:
		return res
	case <-probeCtx.Done():
		triggerAsyncCancel()

		// Probe's own SSH deadline expired while parent context is still active:
		// wait closeGrace for clean exit, then forceClose dead SSH transport and fail over asynchronously.
		if errors.Is(probeCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			timer := time.NewTimer(closeGrace)
			select {
			case <-doneCh:
				timer.Stop()
				return HTTPProbeResult{}
			case <-timer.C:
			}
			mc.forceClose()
			c.markEndpointUnhealthy(epID, probeCtx.Err())
			if !c.closed.Load() {
				go func() {
					failCtx, failCancel := context.WithTimeout(context.Background(), c.cfg.DialTimeout)
					defer failCancel()
					c.failoverFrom(failCtx, epID)
				}()
			}
			return HTTPProbeResult{}
		}

		// External parent cancellation: keep healthy shared SSH transport intact,
		// return {0, ""} immediately, and watch this specific mc until probeDeadline + closeGrace
		// so a blackholed transport (even if already retired) is still force-closed with zero leaked goroutines.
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
		return HTTPProbeResult{}
	}
}

type headerKV struct {
	key string
	val string
}

func normalizeProbeRequest(req HTTPProbeRequest) (string, []headerKV, error) {
	rawURL := strings.TrimSpace(req.URL)
	if rawURL == "" || strings.ContainsAny(rawURL, "\r\n\x00") {
		return "", nil, errors.New("invalid probe url")
	}

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut:
	default:
		return "", nil, fmt.Errorf("unsupported probe method %q", method)
	}

	merged := make(map[string]headerKV)
	order := make([]string, 0, len(req.Headers)+len(req.SecretHeaders)+2)
	setHeader := func(k, v string) error {
		k = strings.TrimSpace(k)
		if k == "" {
			return nil
		}
		if strings.ContainsAny(k, "\r\n:\x00") || strings.ContainsAny(v, "\r\n\x00") {
			return fmt.Errorf("invalid header %q", k)
		}
		lk := strings.ToLower(k)
		if _, exists := merged[lk]; !exists {
			order = append(order, lk)
		}
		merged[lk] = headerKV{key: k, val: v}
		return nil
	}

	// Deterministic header ordering
	pubKeys := make([]string, 0, len(req.Headers))
	for k := range req.Headers {
		pubKeys = append(pubKeys, k)
	}
	sort.Strings(pubKeys)
	for _, k := range pubKeys {
		if err := setHeader(k, req.Headers[k]); err != nil {
			return "", nil, err
		}
	}

	secKeys := make([]string, 0, len(req.SecretHeaders))
	for k := range req.SecretHeaders {
		secKeys = append(secKeys, k)
	}
	sort.Strings(secKeys)
	for _, k := range secKeys {
		if err := setHeader(k, req.SecretHeaders[k]); err != nil {
			return "", nil, err
		}
	}

	// Insert default Content-Type: application/json for non-GET only if not already set case-insensitively.
	if method != http.MethodGet {
		if _, hasCT := merged["content-type"]; !hasCT {
			if err := setHeader("Content-Type", "application/json"); err != nil {
				return "", nil, err
			}
		}
	}

	switch strings.ToLower(strings.TrimSpace(req.AuthType)) {
	case "bearer":
		if req.Token != "" {
			if err := setHeader("Authorization", "Bearer "+req.Token); err != nil {
				return "", nil, err
			}
		}
	case "basic":
		if req.BasicUser != "" || req.BasicPass != "" {
			if strings.ContainsAny(req.BasicUser, "\r\n\x00") || strings.ContainsAny(req.BasicPass, "\r\n\x00") {
				return "", nil, errors.New("invalid basic auth credentials")
			}
			encoded := base64.StdEncoding.EncodeToString([]byte(req.BasicUser + ":" + req.BasicPass))
			if err := setHeader("Authorization", "Basic "+encoded); err != nil {
				return "", nil, err
			}
		}
	case "header":
		if req.Token != "" {
			if _, hasAuth := merged["authorization"]; !hasAuth {
				if err := setHeader("Authorization", req.Token); err != nil {
					return "", nil, err
				}
			}
		}
	}

	out := make([]headerKV, 0, len(order))
	for _, lk := range order {
		out = append(out, merged[lk])
	}
	return method, out, nil
}

func buildCurlProbeConfig(req HTTPProbeRequest) (string, error) {
	method, headers, err := normalizeProbeRequest(req)
	if err != nil {
		return "", err
	}
	if strings.ContainsRune(req.Body, '\x00') {
		return "", errors.New("probe body cannot contain NUL bytes")
	}

	var sb strings.Builder
	sb.WriteString("globoff\n")
	sb.WriteString("no-buffer\n")
	sb.WriteString("url = \"")
	sb.WriteString(curlConfigEscape(strings.TrimSpace(req.URL)))
	sb.WriteString("\"\n")
	sb.WriteString("request = \"")
	sb.WriteString(method)
	sb.WriteString("\"\n")
	for _, h := range headers {
		sb.WriteString("header = \"")
		sb.WriteString(curlConfigEscape(h.key + ": " + h.val))
		sb.WriteString("\"\n")
	}
	if method != http.MethodGet {
		sb.WriteString("data-raw = \"")
		sb.WriteString(curlConfigEscape(req.Body))
		sb.WriteString("\"\n")
	}
	return sb.String(), nil
}

func curlConfigEscape(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			sb.WriteString(`\\`)
		case '"':
			sb.WriteString(`\"`)
		case '\t':
			sb.WriteString(`\t`)
		case '\n':
			sb.WriteString(`\n`)
		case '\r':
			sb.WriteString(`\r`)
		default:
			sb.WriteByte(s[i])
		}
	}
	return sb.String()
}

// parseHTTPResponseHeaders reads leading HTTP response header blocks strictly in a forward single pass,
// skipping non-101 1xx provisional blocks while enforcing a cumulative 64 KiB header cap across all blocks,
// and never inspects body bytes for status lines.
func parseHTTPResponseHeaders(br *bufio.Reader) (statusCode int, contentEncoding string, err error) {
	remaining := MaxProbeHeaderBytes
	for {
		statusLine, err := readBoundedHeaderLine(br, &remaining)
		if err != nil {
			return 0, "", err
		}
		code, ok := parseHTTPStatusLine(statusLine)
		if !ok {
			return 0, "", errors.New("invalid http status line")
		}

		blockEncoding := ""
		seenEncoding := false
		for {
			line, err := readBoundedHeaderLine(br, &remaining)
			if err != nil {
				return 0, "", err
			}
			trimmed := strings.TrimRight(line, "\r\n")
			if trimmed == "" {
				break
			}
			if colon := strings.IndexByte(trimmed, ':'); colon > 0 {
				name := strings.TrimSpace(trimmed[:colon])
				if strings.EqualFold(name, "Content-Encoding") && !seenEncoding {
					seenEncoding = true
					blockEncoding = strings.TrimSpace(trimmed[colon+1:])
				}
			}
		}

		// Skip leading non-101 1xx provisional blocks (matching Go net/http) while keeping the same cumulative header budget.
		if code >= 100 && code < 200 && code != 101 {
			continue
		}
		return code, blockEncoding, nil
	}
}

func readBoundedHeaderLine(br *bufio.Reader, remaining *int) (string, error) {
	var buf []byte
	for {
		if *remaining <= 0 {
			return "", errHeaderLimitExceeded
		}
		b, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		*remaining--
		buf = append(buf, b)
		if b == '\n' {
			return string(buf), nil
		}
	}
}

func parseHTTPStatusLine(line string) (int, bool) {
	trimmed := strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(trimmed, "HTTP/") {
		return 0, false
	}
	sp := strings.IndexByte(trimmed, ' ')
	if sp < 0 {
		return 0, false
	}
	rest := strings.TrimLeft(trimmed[sp+1:], " ")
	if len(rest) < 3 {
		return 0, false
	}
	codeStr := rest[:3]
	if len(rest) > 3 && rest[3] != ' ' && rest[3] != '\t' {
		return 0, false
	}
	code, err := strconv.Atoi(codeStr)
	if err != nil || code < 100 || code > 599 {
		return 0, false
	}
	return code, true
}

// ReadProbeBody reads a probe response body with an independent 64 KiB raw wire and 64 KiB decoded cap,
// decoding single-token Content-Encoding: gzip streams identically across router and device executors.
func ReadProbeBody(r io.Reader, contentEncoding string) (body string, capReached bool, err error) {
	if !strings.EqualFold(strings.TrimSpace(contentEncoding), "gzip") {
		buf := make([]byte, 0, 4096)
		tmp := make([]byte, 4096)
		for len(buf) < MaxProbeBodyBytes {
			rem := MaxProbeBodyBytes - len(buf)
			chunk := tmp
			if rem < len(chunk) {
				chunk = chunk[:rem]
			}
			n, readErr := r.Read(chunk)
			if n > 0 {
				buf = append(buf, chunk[:n]...)
			}
			if len(buf) >= MaxProbeBodyBytes {
				return string(buf[:MaxProbeBodyBytes]), true, nil
			}
			if readErr == io.EOF {
				return string(buf), false, nil
			}
			if readErr != nil {
				return "", false, readErr
			}
		}
		return string(buf[:MaxProbeBodyBytes]), true, nil
	}

	// Peek 1 byte so empty 204/304 responses with Content-Encoding: gzip return "" cleanly.
	var first [1]byte
	var peekN int
	var peekErr error
	for {
		peekN, peekErr = r.Read(first[:])
		if peekN > 0 || peekErr != nil {
			break
		}
	}
	if peekN == 0 {
		if peekErr == io.EOF {
			return "", false, nil
		}
		return "", false, peekErr
	}

	var rawStream io.Reader
	if peekErr == io.EOF {
		rawStream = bytes.NewReader(first[:peekN])
	} else if peekErr != nil {
		rawStream = io.MultiReader(bytes.NewReader(first[:peekN]), errReader{err: peekErr})
	} else {
		rawStream = io.MultiReader(bytes.NewReader(first[:peekN]), r)
	}

	cr := &countingLimitReader{r: rawStream, limit: MaxProbeBodyBytes}
	gz, err := gzip.NewReader(cr)
	if err != nil {
		if cr.underlyingErr != nil {
			return "", false, cr.underlyingErr
		}
		if cr.bytesRead == MaxProbeBodyBytes && errors.Is(err, io.ErrUnexpectedEOF) {
			return "", true, nil
		}
		return "", false, err
	}
	defer func() { _ = gz.Close() }()

	decoded := make([]byte, 0, 4096)
	tmp := make([]byte, 4096)
	for len(decoded) < MaxProbeBodyBytes {
		rem := MaxProbeBodyBytes - len(decoded)
		chunk := tmp
		if rem < len(chunk) {
			chunk = chunk[:rem]
		}
		n, readErr := gz.Read(chunk)
		if n > 0 {
			decoded = append(decoded, chunk[:n]...)
		}
		if len(decoded) >= MaxProbeBodyBytes {
			return string(decoded[:MaxProbeBodyBytes]), true, nil
		}
		if readErr == io.EOF {
			if cr.underlyingErr != nil {
				return "", false, cr.underlyingErr
			}
			return string(decoded), cr.bytesRead >= MaxProbeBodyBytes, nil
		}
		if readErr != nil {
			if cr.underlyingErr != nil {
				return "", false, cr.underlyingErr
			}
			if cr.bytesRead == MaxProbeBodyBytes && errors.Is(readErr, io.ErrUnexpectedEOF) {
				return string(decoded), true, nil
			}
			return "", false, readErr
		}
	}
	return string(decoded[:MaxProbeBodyBytes]), true, nil
}

type countingLimitReader struct {
	r             io.Reader
	limit         int
	bytesRead     int
	underlyingErr error
}

func (c *countingLimitReader) Read(p []byte) (int, error) {
	if c.bytesRead >= c.limit {
		return 0, io.EOF
	}
	rem := c.limit - c.bytesRead
	if len(p) > rem {
		p = p[:rem]
	}
	n, err := c.r.Read(p)
	c.bytesRead += n
	if err != nil && err != io.EOF && c.underlyingErr == nil {
		c.underlyingErr = err
	}
	return n, err
}

type errReader struct {
	err error
}

func (e errReader) Read([]byte) (int, error) {
	return 0, e.err
}

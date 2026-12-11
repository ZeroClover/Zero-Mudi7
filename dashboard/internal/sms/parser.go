package sms

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/unicode"
)

var (
	reYYMMDD = regexp.MustCompile(`^[0-9]{2}-[0-9]{2}-[0-9]{2}\s+[0-9]{2}:[0-9]{2}:[0-9]{2}$`)
)

// ParsedSpoolMessage holds decoded metadata and UTF-8 body from a single smstools3 spool file.
type ParsedSpoolMessage struct {
	Direction       string // inbound | outbound
	Slot            int
	SlotUnverified  bool
	Sender          string
	SenderTOA       string
	Recipient       string
	RecipientTOA    string
	Body            string
	SpoolDir        string
	SpoolBasename   string
	ContentHash     string
	SentTimestamp   string
	RouterTimestamp string
	ReceivedAtUTC   time.Time
	TimestampParsed bool
	Status          string
}

// ParseSpoolFile decodes an smstools3 spool file natively in memory (UCS2/UTF-16BE, UTF-8, ISO-8859-15).
func ParseSpoolFile(raw []byte, spoolDir, basename string, routerLoc *time.Location) (*ParsedSpoolMessage, error) {
	if routerLoc == nil {
		routerLoc = time.UTC
	}
	if len(raw) == 0 {
		return nil, errors.New("empty sms spool file")
	}

	headerBytes, bodyBytes, hasSep := splitHeaderBody(raw)
	if !hasSep {
		return nil, errors.New("missing header/body separator in sms spool file")
	}
	headers := parseHeaders(string(headerBytes))
	if len(headers) == 0 {
		return nil, errors.New("missing headers in sms spool file")
	}

	slot := 0
	if s, err := strconv.Atoi(strings.TrimSpace(headers["slot"])); err == nil && (s == 1 || s == 2) {
		slot = s
	} else {
		switch strings.ToUpper(strings.TrimSpace(headers["modem"])) {
		case "GMS1", "GSM1":
			slot = 1
		case "GMS2", "GSM2":
			slot = 2
		}
	}
	slotUnverified := false
	if slot != 1 && slot != 2 {
		slot = 1
		slotUnverified = true
	}

	alphabet := strings.ToUpper(strings.TrimSpace(headers["alphabet"]))
	charset := strings.ToUpper(strings.TrimSpace(headers["charset"]))
	isUTF8 := alphabet == "UTF-8" || charset == "UTF-8"
	if isUTF8 && !utf8.Valid(bodyBytes) {
		return nil, errors.New("incomplete or invalid UTF-8 sms spool body")
	}
	if rawLen := strings.TrimSpace(headers["length"]); rawLen != "" {
		declaredLen, err := strconv.Atoi(rawLen)
		if errors.Is(err, strconv.ErrRange) {
			return nil, fmt.Errorf("out-of-range Length header %q in sms spool file", rawLen)
		}
		if err == nil && declaredLen > 0 {
			switch {
			case isUCSAlphabet(alphabet, charset):
				if len(bodyBytes)/2 < declaredLen {
					return nil, fmt.Errorf("truncated sms spool body: got %d UCS2 units, expected at least %d", len(bodyBytes)/2, declaredLen)
				}
			case isUTF8:
				// Accept complete UTF-8 bodies under both character-count (smstools3 Length before iso_utf8)
				// and byte-count conventions while rejecting truncated snapshots.
				if utf8.RuneCount(bodyBytes) < declaredLen && len(bodyBytes) != declaredLen {
					return nil, fmt.Errorf("truncated sms spool body: got %d UTF-8 runes (%d bytes), expected at least %d", utf8.RuneCount(bodyBytes), len(bodyBytes), declaredLen)
				}
			default:
				if len(bodyBytes) < declaredLen {
					return nil, fmt.Errorf("truncated sms spool body: got %d bytes, expected at least %d", len(bodyBytes), declaredLen)
				}
			}
		}
	}
	decodedBody, err := decodeBody(bodyBytes, alphabet, charset)
	if err != nil {
		return nil, fmt.Errorf("decode body (%s/%s): %w", alphabet, charset, err)
	}
	// Normalize CRLF -> LF while keeping blank lines and internal newlines exact.
	decodedBody = strings.ReplaceAll(decodedBody, "\r\n", "\n")

	direction := "inbound"
	status := "received"
	switch spoolDir {
	case "outgoing":
		direction = "outbound"
		status = "queued"
	case "checked":
		direction = "outbound"
		status = "sending"
	case "sent":
		direction = "outbound"
		status = "sent"
	case "failed":
		direction = "outbound"
		status = "failed"
	case "storage":
		direction = "inbound"
		status = "stored"
	case "incoming":
		direction = "inbound"
		status = "received"
	default:
		if headers["to"] != "" && headers["from"] == "" {
			direction = "outbound"
			status = "queued"
		}
	}

	rawFrom := headers["from"]
	fromTOA := headers["from_toa"]
	sender := NormalizeSender(rawFrom, fromTOA)

	rawTo := headers["to"]
	toTOA := headers["to_toa"]
	recipient := NormalizeSender(rawTo, toTOA)

	rawSent := strings.TrimSpace(headers["sent"])
	sentExpanded, _ := ExpandRouterTimestamp(rawSent, routerLoc)

	rawRecv := strings.TrimSpace(headers["received"])
	if rawRecv == "" {
		rawRecv = rawSent
	}

	if direction == "outbound" {
		if recipient == "" {
			return nil, errors.New("missing To header in outbound sms spool file")
		}
	} else {
		if rawRecv == "" {
			return nil, errors.New("missing Received/Sent header in inbound sms spool file")
		}
		hasRouterMeta := headers["slot"] != "" || headers["modem"] != "" || headers["bus"] != ""
		if sender == "" && (strings.TrimSpace(decodedBody) == "" || !hasRouterMeta) {
			return nil, errors.New("missing From header in inbound sms spool file")
		}
	}

	recvExpanded, recvUTC := ExpandRouterTimestamp(rawRecv, routerLoc)
	tsParsed := !recvUTC.IsZero()
	if !tsParsed {
		recvUTC = time.Now().UTC()
		if recvExpanded == "" {
			recvExpanded = recvUTC.In(routerLoc).Format("2006-01-02 15:04:05")
		}
	}

	hashInput := strings.Join([]string{
		rawFrom,
		rawSent,
		rawRecv,
		strconv.Itoa(slot),
		decodedBody,
	}, "\n")
	sum := sha256.Sum256([]byte(hashInput))

	return &ParsedSpoolMessage{
		Direction:       direction,
		Slot:            slot,
		SlotUnverified:  direction == "inbound" && slotUnverified,
		Sender:          sender,
		SenderTOA:       fromTOA,
		Recipient:       recipient,
		RecipientTOA:    toTOA,
		Body:            decodedBody,
		SpoolDir:        spoolDir,
		SpoolBasename:   basename,
		ContentHash:     hex.EncodeToString(sum[:]),
		SentTimestamp:   sentExpanded,
		RouterTimestamp: recvExpanded,
		ReceivedAtUTC:   recvUTC,
		TimestampParsed: tsParsed,
		Status:          status,
	}, nil
}

// NormalizeSender preserves full sender text (spaces, # prefixes) and prepends '+' strictly when
// TOA contains "international" and the sender does not already start with '+'.
func NormalizeSender(rawFrom, fromTOA string) string {
	trimmed := strings.TrimSpace(rawFrom)
	if trimmed == "" {
		return ""
	}
	if strings.Contains(strings.ToLower(fromTOA), "international") && !strings.HasPrefix(trimmed, "+") {
		return "+" + trimmed
	}
	return trimmed
}

// ExpandRouterTimestamp expands smstools3 YY-MM-DD HH:MM:SS into 20YY-MM-DD HH:MM:SS and parses
// it in the router's local timezone, returning the expanded string and UTC time.
func ExpandRouterTimestamp(raw string, routerLoc *time.Location) (string, time.Time) {
	if routerLoc == nil {
		routerLoc = time.UTC
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", time.Time{}
	}
	if reYYMMDD.MatchString(trimmed) {
		trimmed = "20" + trimmed
	}
	t, err := time.ParseInLocation("2006-01-02 15:04:05", trimmed, routerLoc)
	if err != nil {
		return trimmed, time.Time{}
	}
	return trimmed, t.UTC()
}

func splitHeaderBody(raw []byte) ([]byte, []byte, bool) {
	crlfIdx := bytes.Index(raw, []byte("\r\n\r\n"))
	lfIdx := bytes.Index(raw, []byte("\n\n"))
	if crlfIdx >= 0 && (lfIdx < 0 || crlfIdx < lfIdx) {
		return raw[:crlfIdx], raw[crlfIdx+4:], true
	}
	if lfIdx >= 0 {
		return raw[:lfIdx], raw[lfIdx+2:], true
	}
	return raw, nil, false
}

func parseHeaders(headerText string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(strings.ReplaceAll(headerText, "\r\n", "\n"), "\n") {
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:colon]))
		v := strings.TrimSpace(line[colon+1:])
		out[k] = v
	}
	return out
}

func isUCSAlphabet(alphabet, charset string) bool {
	return alphabet == "UCS" || alphabet == "UCS2" || alphabet == "UNICODE" || alphabet == "UTF-16BE" || charset == "UTF-16BE"
}

func decodeBody(body []byte, alphabet, charset string) (string, error) {
	if len(body) == 0 {
		return "", nil
	}
	if isUCSAlphabet(alphabet, charset) {
		// Trim odd trailing byte only if malformed, otherwise decode exact UTF-16BE
		if len(body)%2 != 0 {
			return "", errors.New("odd byte count in UCS2/UTF-16BE payload")
		}
		dec := unicode.UTF16(unicode.BigEndian, unicode.IgnoreBOM).NewDecoder()
		out, err := dec.Bytes(body)
		if err != nil {
			return "", err
		}
		return string(out), nil
	}
	if alphabet == "ISO" || alphabet == "ISO-8859-15" || alphabet == "ISO8859-15" {
		dec := charmap.ISO8859_15.NewDecoder()
		out, err := dec.Bytes(body)
		if err != nil {
			return "", err
		}
		return string(out), nil
	}
	return string(body), nil
}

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

	headerBytes, bodyBytes := splitHeaderBody(raw)
	headers := parseHeaders(string(headerBytes))

	slot := 1
	if s, err := strconv.Atoi(strings.TrimSpace(headers["slot"])); err == nil && (s == 1 || s == 2) {
		slot = s
	}

	alphabet := strings.ToUpper(strings.TrimSpace(headers["alphabet"]))
	charset := strings.ToUpper(strings.TrimSpace(headers["charset"]))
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

func splitHeaderBody(raw []byte) ([]byte, []byte) {
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		lfIdx := bytes.Index(raw, []byte("\n\n"))
		if lfIdx < 0 || idx < lfIdx {
			return raw[:idx], raw[idx+4:]
		}
	}
	if idx := bytes.Index(raw, []byte("\n\n")); idx >= 0 {
		return raw[:idx], raw[idx+2:]
	}
	return raw, nil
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

func decodeBody(body []byte, alphabet, charset string) (string, error) {
	if len(body) == 0 {
		return "", nil
	}
	isUCS := alphabet == "UCS" || alphabet == "UCS2" || alphabet == "UNICODE" || alphabet == "UTF-16BE" || charset == "UTF-16BE"
	if isUCS {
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

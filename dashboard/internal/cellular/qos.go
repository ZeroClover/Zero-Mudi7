package cellular

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	reQNWINFO  = regexp.MustCompile(`\+QNWINFO:\s*"([^"]+)","([^"]+)","([^"]+)",(\d+)`)
	reNR5GQoS  = regexp.MustCompile(`\+QNWCFG:\s*"nr5g_qos",(\d+),"([^"]*)",(\d+),(\d+)`)
	reNR5GAMBR = regexp.MustCompile(`\+QNWCFG:\s*"nr5g_ambr","([^"]*)",(\d+),(\d+),(\d+),(\d+)`)
	reLTEQoS   = regexp.MustCompile(`\+QNWCFG:\s*"lte_qos",(\d+),"([^"]*)",(\d+)`)
	reLTEAMBR  = regexp.MustCompile(`\+QNWCFG:\s*"lte_ambr","([^"]*)",(\d+),(\d+)`)
)

// PollSlowQoS runs serialized gl_modem AT queries for RAT, QCI/5QI, QFI, and AMBR on the active slot.
func (c *Collector) PollSlowQoS(ctx context.Context) (*QoSInfo, error) {
	if c.scheduler == nil {
		return nil, fmt.Errorf("scheduler unavailable")
	}

	for attempt := 0; attempt < 2; attempt++ {
		c.mu.RLock()
		if c.snapshot == nil || !c.snapshot.Available || (c.snapshot.CurrentSimSlot != 1 && c.snapshot.CurrentSimSlot != 2) {
			c.mu.RUnlock()
			return nil, nil
		}
		activeSlot := c.snapshot.CurrentSimSlot
		startEpoch := c.bearerEpoch
		c.mu.RUnlock()

		qnwOut, err := c.scheduler.RunModemAT(ctx, activeSlot, "AT+QNWINFO")
		if err != nil {
			return nil, err
		}
		info := ParseQNWINFO(qnwOut)
		info.QueriedAt = time.Now().UTC().Format(time.RFC3339)

		if info.RAT == "NR5G-SA" {
			if qosOut, err := c.scheduler.RunModemAT(ctx, activeSlot, `AT+QNWCFG="nr5g_qos"`); err == nil {
				ParseNR5GQoSInto(qosOut, &info)
			}
			if ambrOut, err := c.scheduler.RunModemAT(ctx, activeSlot, `AT+QNWCFG="nr5g_ambr"`); err == nil {
				ParseNR5GAMBRInto(ambrOut, &info)
			}
		} else {
			if qosOut, err := c.scheduler.RunModemAT(ctx, activeSlot, `AT+QNWCFG="lte_qos"`); err == nil {
				ParseLTEQoSInto(qosOut, &info)
			}
			if ambrOut, err := c.scheduler.RunModemAT(ctx, activeSlot, `AT+QNWCFG="lte_ambr"`); err == nil {
				ParseLTEAMBRInto(ambrOut, &info)
			}
		}

		c.mu.Lock()
		stale := c.bearerEpoch != startEpoch ||
			c.snapshot == nil || !c.snapshot.Available ||
			c.snapshot.CurrentSimSlot != activeSlot
		if stale {
			c.mu.Unlock()
			continue
		}
		qosCopy := info
		c.qos = &qosCopy
		c.qosSlot = activeSlot
		next := cloneSnapshotLocked(c.snapshot, 24)
		nextQoS := info
		next.QoS = &nextQoS
		c.snapshot = &next
		c.mu.Unlock()

		if c.broker != nil {
			c.broker.Publish("cellular.updated", c.CurrentSnapshot(24))
		}
		return &info, nil
	}
	return nil, nil
}

// ParseQNWINFO parses AT+QNWINFO output into RAT, duplex mode, PLMN, band, and ARFCN.
func ParseQNWINFO(out string) QoSInfo {
	var info QoSInfo
	all := reQNWINFO.FindAllStringSubmatch(out, -1)
	if len(all) == 0 {
		return info
	}
	upperOut := strings.ToUpper(out)
	hasNR := strings.Contains(upperOut, "NR5G")
	hasLTE := strings.Contains(upperOut, "LTE")

	// Prefer the NR5G leg for band/ARFCN when LTE and NR5G lines coexist (NR5G-NSA).
	chosen := all[0]
	for _, m := range all {
		if strings.Contains(strings.ToUpper(m[1]), "NR5G") {
			chosen = m
			break
		}
	}

	act := strings.ToUpper(chosen[1])
	info.PLMN = chosen[2]
	info.Band = chosen[3]
	if arfcn, err := strconv.Atoi(chosen[4]); err == nil {
		info.ARFCN = arfcn
	}

	if strings.Contains(act, "TDD") {
		info.Duplex = "TDD"
	} else if strings.Contains(act, "FDD") {
		info.Duplex = "FDD"
	}

	switch {
	case hasNR && hasLTE:
		info.RAT = "NR5G-NSA"
	case strings.Contains(act, "NR5G") || hasNR:
		info.RAT = "NR5G-SA"
	case strings.Contains(act, "LTE") || hasLTE:
		info.RAT = "LTE"
	default:
		info.RAT = act
	}
	return info
}

// ParseNR5GQoSInto decodes +QNWCFG: "nr5g_qos",<idx>,"<apn>",<qfi>,<5qi>.
func ParseNR5GQoSInto(out string, info *QoSInfo) {
	m := reNR5GQoS.FindStringSubmatch(out)
	if len(m) != 5 {
		return
	}
	if info.APN == "" {
		info.APN = m[2]
	}
	if qfi, err := strconv.Atoi(m[3]); err == nil {
		info.QFI = &qfi
	}
	if fiveQI, err := strconv.Atoi(m[4]); err == nil {
		info.FiveQI = &fiveQI
	}
}

// ParseNR5GAMBRInto decodes +QNWCFG: "nr5g_ambr","<apn>",<dl_unit>,<dl_val>,<ul_unit>,<ul_val>.
func ParseNR5GAMBRInto(out string, info *QoSInfo) {
	info.AMBRLabel = "Session-AMBR"
	m := reNR5GAMBR.FindStringSubmatch(out)
	if len(m) != 6 {
		return
	}
	if info.APN == "" {
		info.APN = m[1]
	}
	dlUnit, _ := strconv.Atoi(m[2])
	dlVal, _ := strconv.ParseInt(m[3], 10, 64)
	ulUnit, _ := strconv.Atoi(m[4])
	ulVal, _ := strconv.ParseInt(m[5], 10, 64)

	info.AMBRDownload = formatTS24501AMBR(dlUnit, dlVal)
	info.AMBRUpload = formatTS24501AMBR(ulUnit, ulVal)
	info.AMBRDownloadRaw = &dlVal
	info.AMBRUploadRaw = &ulVal
}

// ParseLTEQoSInto decodes +QNWCFG: "lte_qos",<idx>,"<apn>",<qci>.
func ParseLTEQoSInto(out string, info *QoSInfo) {
	m := reLTEQoS.FindStringSubmatch(out)
	if len(m) != 4 {
		return
	}
	if info.APN == "" {
		info.APN = m[2]
	}
	if qci, err := strconv.Atoi(m[3]); err == nil {
		info.QCI = &qci
	}
}

// ParseLTEAMBRInto decodes +QNWCFG: "lte_ambr","<apn>",<dl_ambr>,<ul_ambr>, labeling it APN-AMBR
// and preserving raw integer values when unit scaling is unconfirmed.
func ParseLTEAMBRInto(out string, info *QoSInfo) {
	info.AMBRLabel = "APN-AMBR"
	m := reLTEAMBR.FindStringSubmatch(out)
	if len(m) != 4 {
		return
	}
	if info.APN == "" {
		info.APN = m[1]
	}
	dlRaw, _ := strconv.ParseInt(m[2], 10, 64)
	ulRaw, _ := strconv.ParseInt(m[3], 10, 64)
	info.AMBRDownloadRaw = &dlRaw
	info.AMBRUploadRaw = &ulRaw
	info.AMBRDownload = fmt.Sprintf("%d (raw)", dlRaw)
	info.AMBRUpload = fmt.Sprintf("%d (raw)", ulRaw)
}

func formatTS24501AMBR(unit int, val int64) string {
	switch unit {
	case 1:
		return fmt.Sprintf("%d Kbps", val)
	case 2:
		return fmt.Sprintf("%d Kbps", val*4)
	case 3:
		return fmt.Sprintf("%d Kbps", val*16)
	case 4:
		return fmt.Sprintf("%d Kbps", val*64)
	case 5:
		return fmt.Sprintf("%d Kbps", val*256)
	case 6:
		return fmt.Sprintf("%d Mbps", val)
	case 7:
		return fmt.Sprintf("%d Mbps", val*4)
	case 8:
		return fmt.Sprintf("%d Mbps", val*16)
	case 9:
		return fmt.Sprintf("%d Mbps", val*64)
	case 10:
		return fmt.Sprintf("%d Mbps", val*256)
	case 11:
		return fmt.Sprintf("%d Gbps", val)
	default:
		return fmt.Sprintf("%d (unit %d)", val, unit)
	}
}

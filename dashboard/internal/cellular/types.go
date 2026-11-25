package cellular

import (
	"encoding/json"
	"strconv"
	"strings"
)

const radioSentinel = -32768

// FlexInt decodes a JSON number or numeric string (firmware emits slot as "2" in network info vs 2 elsewhere).
type FlexInt int

func (f *FlexInt) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" || s == `""` {
		*f = 0
		return nil
	}
	if strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) {
		var str string
		if err := json.Unmarshal(data, &str); err != nil {
			return err
		}
		if strings.TrimSpace(str) == "" {
			*f = 0
			return nil
		}
		v, err := strconv.Atoi(strings.TrimSpace(str))
		if err != nil {
			return err
		}
		*f = FlexInt(v)
		return nil
	}
	var v int
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*f = FlexInt(v)
	return nil
}

// FlexInt64 decodes a JSON integer or numeric string (firmware emits traffic_total as string).
type FlexInt64 int64

func (f *FlexInt64) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "null" || s == `""` {
		*f = 0
		return nil
	}
	if strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) {
		var str string
		if err := json.Unmarshal(data, &str); err != nil {
			return err
		}
		if strings.TrimSpace(str) == "" {
			*f = 0
			return nil
		}
		v, err := strconv.ParseInt(strings.TrimSpace(str), 10, 64)
		if err != nil {
			return err
		}
		*f = FlexInt64(v)
		return nil
	}
	var v int64
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*f = FlexInt64(v)
	return nil
}

// DerivedCellID decomposes hex cell identifiers into LTE eNB+sector or NR gNB+cell components.
type DerivedCellID struct {
	Technology string  `json:"technology"` // "NR5G" or "LTE"
	CellIDHex  string  `json:"cell_id_hex"`
	CellIDDec  uint64  `json:"cell_id_dec"`
	ENBID      *uint64 `json:"enb_id,omitempty"`
	SectorID   *uint64 `json:"sector_id,omitempty"`
	GNBIDBits  int     `json:"gnb_id_bits,omitempty"`
	GNBID      *uint64 `json:"gnb_id,omitempty"`
	NRCellID   *uint64 `json:"nr_cell_id,omitempty"`
}

// CellComponent represents a PCC (ca=0) or SCC (ca>=1) carrier leg with -32768 sentinels mapped to nil.
type CellComponent struct {
	CA               int     `json:"ca"`
	Role             string  `json:"role"` // "PCC" or "SCC"
	NetworkType      int     `json:"network_type"`
	NetworkTypeLabel string  `json:"network_type_label"`
	Band             int     `json:"band"`
	BandLabel        string  `json:"band_label"`
	Bandwidth        float64 `json:"bandwidth"`
	PCI              int     `json:"pci"`
	EARFCN           int     `json:"earfcn"`
	RSRP             *int    `json:"rsrp"`
	RSRQ             *int    `json:"rsrq"`
	RSSI             *int    `json:"rssi"`
	SINR             *int    `json:"sinr"`
	RSCP             *int    `json:"rscp"`
	ECIO             *int    `json:"ecio"`
	SNR              *int    `json:"snr"`
	Strength         *int    `json:"strength"`
}

// SignalSample records a point-in-time primary-cell radio sample.
type SignalSample struct {
	Timestamp string `json:"timestamp"`
	RSRP      *int   `json:"rsrp"`
	RSRQ      *int   `json:"rsrq"`
	SINR      *int   `json:"sinr"`
	RSSI      *int   `json:"rssi"`
}

// NetworkSessionInfo captures active L3 interface addresses, routes, DNS, and uptime.
type NetworkSessionInfo struct {
	L3Device string   `json:"l3_device"`
	Proto    string   `json:"proto"`
	Up       bool     `json:"up"`
	Uptime   int64    `json:"uptime"`
	IPv4     []string `json:"ipv4"`
	IPv6     []string `json:"ipv6"`
	Gateway  string   `json:"gateway"`
	Gateways []string `json:"gateways,omitempty"`
	DNS      []string `json:"dns"`
}

// FailoverConfig mirrors gl-session modem.get_slot_failover_config.
type FailoverConfig struct {
	EnableSwitch     bool          `json:"enable_switch"`
	FailoverInterval int           `json:"failover_interval"`
	ESim2Enable      bool          `json:"esim2_enable"`
	CurrentSim       int           `json:"current_sim"`
	SlotPriority     []int         `json:"slot_priority"`
	SlotType         map[int]int   `json:"slot_type"` // slot -> 0(physical) / 1(esim)
}

// QoSInfo captures RAT-appropriate QCI/5QI, QFI, and Session-AMBR / APN-AMBR telemetry.
type QoSInfo struct {
	RAT             string   `json:"rat"` // NR5G-SA, NR5G-NSA, LTE
	Duplex          string   `json:"duplex,omitempty"`
	PLMN            string   `json:"plmn,omitempty"`
	Band            string   `json:"band,omitempty"`
	ARFCN           int      `json:"arfcn,omitempty"`
	APN             string   `json:"apn,omitempty"`
	QFI             *int     `json:"qfi,omitempty"`
	FiveQI          *int     `json:"five_qi,omitempty"`
	QCI             *int     `json:"qci,omitempty"`
	AMBRLabel       string   `json:"ambr_label,omitempty"` // "Session-AMBR" or "APN-AMBR"
	AMBRDownload    string   `json:"ambr_download,omitempty"`
	AMBRUpload      string   `json:"ambr_upload,omitempty"`
	AMBRDownloadRaw *int64   `json:"ambr_download_raw,omitempty"`
	AMBRUploadRaw   *int64   `json:"ambr_upload_raw,omitempty"`
	QueriedAt       string   `json:"queried_at,omitempty"`
}

// ESIMProfile holds read-only metadata for an installed or seed eSIM profile.
type ESIMProfile struct {
	Name    string `json:"name"`
	ICCID   string `json:"iccid"`
	State   int    `json:"state"`
	Enabled bool   `json:"enabled"`
	IsSeed  bool   `json:"is_seed,omitempty"`
}

// ESIMStatus holds read-only eUICC status and installed/seed profiles for Slot 2.
type ESIMStatus struct {
	Supported         bool          `json:"supported"`
	Enabled           bool          `json:"enabled"`
	EID               string        `json:"eid,omitempty"`
	ActiveICCID       string        `json:"active_iccid,omitempty"`
	FreeMemoryBytes   *int64        `json:"free_memory_bytes,omitempty"`
	FreeMemoryDisplay string        `json:"free_memory_display"`
	Profiles          []ESIMProfile `json:"profiles"`
	SeedProfiles      []ESIMProfile `json:"seed_profiles"`
	UpdatedAt         string        `json:"updated_at,omitempty"`
	Error             string        `json:"error,omitempty"`
}

// SIMSlotSnapshot represents full DSDS state and radio telemetry for one SIM slot.
type SIMSlotSnapshot struct {
	Slot              int             `json:"slot"`
	ActiveData        bool            `json:"active_data"`
	RoleLabel         string          `json:"role_label"` // "Active Data" | "Standby" | "Empty"
	Type              int             `json:"type"`       // 0 physical, 1 eSIM
	TypeLabel         string          `json:"type_label"` // "Physical SIM" | "Built-In eSIM"
	ESimSupported     bool            `json:"esim_supported"`
	Registered        bool            `json:"registered"`
	CMStatus          int             `json:"cm_status"`
	SIMStatus         int             `json:"sim_status"`
	Carrier           string          `json:"carrier"`
	MCC               string          `json:"mcc"`
	MNC               string          `json:"mnc"`
	FriendlyName      string          `json:"friendly_name"`
	ICCID             string          `json:"iccid"`
	IMSI              string          `json:"imsi"`
	IMEI              string          `json:"imei"`
	MSISDN            string          `json:"msisdn"`
	APN               string          `json:"apn"`
	Strength          int             `json:"strength"`
	Technology        int             `json:"technology"`
	TechnologyLabel   string          `json:"technology_label"`
	TrafficTotalBytes int64           `json:"traffic_total_bytes"`
	TACHex            string          `json:"tac_hex"`
	CellIDHex         string          `json:"cell_id_hex"`
	DerivedCellID     *DerivedCellID  `json:"derived_cell_id,omitempty"`
	Components        []CellComponent `json:"components"`
	TotalBandwidthMHz float64         `json:"total_bandwidth_mhz"`
}

// Snapshot is the unified cellular dashboard payload.
type Snapshot struct {
	Available        bool                  `json:"available"`
	UpdatedAt        string                `json:"updated_at"`
	ModemName        string                `json:"modem_name"`
	ModemVersion     string                `json:"modem_version"`
	StandbyType      int                   `json:"standby_type"`
	CurrentSimSlot   int                   `json:"current_sim_slot"`
	SlotSwitchEnable bool                  `json:"slot_switch_enable"`
	WanSpeedRxBps    int64                 `json:"wan_speed_rx_bps"`
	WanSpeedTxBps    int64                 `json:"wan_speed_tx_bps"`
	Network          *NetworkSessionInfo   `json:"network,omitempty"`
	Failover         *FailoverConfig       `json:"failover,omitempty"`
	Slots            []SIMSlotSnapshot     `json:"slots"`
	QoS              *QoSInfo              `json:"qos,omitempty"`
	ESIM             *ESIMStatus           `json:"esim,omitempty"`
	SignalHistory    map[int][]SignalSample `json:"signal_history"`
	GNBIDBits        int                   `json:"gnb_id_bits"`
}

// NetworkTypeLabel converts GL.iNet ubus network_type integers to human-readable labels.
func NetworkTypeLabel(t int) string {
	switch t {
	case 5:
		return "NR5G"
	case 4:
		return "LTE"
	case 3:
		return "WCDMA"
	case 2:
		return "UMTS"
	default:
		if t == 0 {
			return "Unknown"
		}
		return "RAT-" + strconv.Itoa(t)
	}
}

// ComputeDerivedCellID derives LTE eNB+Sector (20/8) or 5G NR gNB+Cell (22..32 bit split) from hex cell_id.
func ComputeDerivedCellID(cellIDHex string, networkType int, gnbBits int) *DerivedCellID {
	hexStr := strings.TrimSpace(cellIDHex)
	if hexStr == "" {
		return nil
	}
	val, err := strconv.ParseUint(hexStr, 16, 64)
	if err != nil {
		return nil
	}
	if gnbBits < 22 || gnbBits > 32 {
		gnbBits = 24
	}

	isNR := networkType == 5 || len(hexStr) >= 8
	if isNR {
		cellBits := 36 - gnbBits
		if cellBits < 0 {
			cellBits = 0
		}
		gnb := val >> uint(cellBits)
		mask := uint64((1 << uint(cellBits)) - 1)
		nrCell := val & mask
		return &DerivedCellID{
			Technology: "NR5G",
			CellIDHex:  strings.ToUpper(hexStr),
			CellIDDec:  val,
			GNBIDBits:  gnbBits,
			GNBID:      &gnb,
			NRCellID:   &nrCell,
		}
	}

	// LTE 28-bit ECI: 20-bit eNB ID + 8-bit sector ID
	enb := val >> 8
	sector := val & 0xFF
	return &DerivedCellID{
		Technology: "LTE",
		CellIDHex:  strings.ToUpper(hexStr),
		CellIDDec:  val,
		ENBID:      &enb,
		SectorID:   &sector,
	}
}

func nullableRadio(v int) *int {
	if v == radioSentinel {
		return nil
	}
	cp := v
	return &cp
}

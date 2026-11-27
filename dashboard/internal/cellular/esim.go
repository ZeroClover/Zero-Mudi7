package cellular

import (
	"context"
	"errors"
	"fmt"
	"time"
)

const esimQueryCommand = `
echo "===PROFILE_INFO==="; ubus call gl-session call '{"module":"modem","func":"get_profile_info","params":{"bus":"cpu","slot":2}}'
echo "===LPA_INFO2==="; /usr/bin/curl -sS --max-time 3 -X POST http://127.0.0.1:3456/sdk/v1 -H 'Content-Type: application/json' -d '{"method":"info2","env":1}' 2>/dev/null || true
`

// RefreshESIM queries read-only eSIM profile inventory and optional LPA non-volatile free memory on Slot 2.
func (c *Collector) RefreshESIM(ctx context.Context) (*ESIMStatus, error) {
	if c.connector == nil {
		return nil, fmt.Errorf("router connector unavailable")
	}
	execCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	out, _, err := c.connector.RunCommand(execCtx, esimQueryCommand, nil)
	if err != nil {
		return nil, err
	}
	status, err := ParseESIMResponse(string(out), true, time.Now().UTC())
	if err != nil {
		return nil, err
	}

	c.registerSensitiveESIM(status)
	c.mu.Lock()
	c.esim = status
	if c.snapshot != nil {
		next := cloneSnapshotLocked(c.snapshot, 24)
		stCopy := *status
		stCopy.Profiles = append([]ESIMProfile(nil), status.Profiles...)
		stCopy.SeedProfiles = append([]ESIMProfile(nil), status.SeedProfiles...)
		next.ESIM = &stCopy
		c.snapshot = &next
	}
	c.mu.Unlock()

	if c.broker != nil {
		c.broker.Publish("cellular.updated", c.CurrentSnapshot(24))
	}
	return status, nil
}

func (c *Collector) registerSensitiveESIM(status *ESIMStatus) {
	if c.redactor == nil || status == nil {
		return
	}
	vals := []string{status.EID, status.ActiveICCID}
	for _, p := range status.Profiles {
		vals = append(vals, p.ICCID)
	}
	for _, p := range status.SeedProfiles {
		vals = append(vals, p.ICCID)
	}
	c.redactor.AddSecrets(vals...)
}

// ParseESIMResponse parses modem.get_profile_info and optional LPA info2 JSON outputs.
// Returns an explicit error whenever PROFILE_INFO is unreadable, returns a non-zero err_code
// (e.g. err_code 20002057 in Physical SIM mode), or omits/nulls profile_list.
func ParseESIMResponse(raw string, enabled bool, now time.Time) (*ESIMStatus, error) {
	sections := splitSections(raw)
	st := &ESIMStatus{
		Supported:         true,
		Enabled:           enabled,
		FreeMemoryDisplay: "Unavailable",
		Profiles:          []ESIMProfile{},
		SeedProfiles:      []ESIMProfile{},
		UpdatedAt:         now.Format(time.RFC3339),
	}

	type rawProfile struct {
		Name    string `json:"name"`
		Nick    string `json:"nickname"`
		ICCID   string `json:"iccid"`
		State   int    `json:"state"`
		Enable  int    `json:"enable"`
		Enabled bool   `json:"enabled"`
	}
	type rawResult struct {
		ErrCode         int           `json:"err_code"`
		ErrMsg          string        `json:"err_msg"`
		EID             string        `json:"eid"`
		ICCID           string        `json:"iccid"`
		ProfileList     *[]rawProfile `json:"profile_list"`
		SeedProfileList []rawProfile  `json:"seed_profile_list"`
	}
	var profWrap struct {
		ErrCode int        `json:"err_code"`
		ErrMsg  string     `json:"err_msg"`
		Result  *rawResult `json:"result"`
	}
	if err := parseSectionJSON(sections["PROFILE_INFO"], &profWrap); err != nil {
		return nil, fmt.Errorf("esim profile_info unreadable: %w", err)
	}
	if profWrap.ErrCode != 0 {
		return nil, fmt.Errorf("esim profile_info error %d: %s", profWrap.ErrCode, profWrap.ErrMsg)
	}
	if profWrap.Result == nil {
		return nil, errors.New("esim profile_info missing result")
	}
	if profWrap.Result.ErrCode != 0 {
		return nil, fmt.Errorf("esim profile_info error %d: %s", profWrap.Result.ErrCode, profWrap.Result.ErrMsg)
	}
	if profWrap.Result.ProfileList == nil {
		return nil, errors.New("esim profile_info missing profile_list")
	}

	st.EID = profWrap.Result.EID
	st.ActiveICCID = profWrap.Result.ICCID
	for _, p := range *profWrap.Result.ProfileList {
		name := p.Name
		if name == "" {
			name = p.Nick
		}
		isEnabled := p.Enabled || p.Enable == 1 || p.State == 1 || (st.ActiveICCID != "" && p.ICCID == st.ActiveICCID)
		st.Profiles = append(st.Profiles, ESIMProfile{
			Name:    name,
			ICCID:   p.ICCID,
			State:   p.State,
			Enabled: isEnabled,
		})
	}
	for _, p := range profWrap.Result.SeedProfileList {
		name := p.Name
		if name == "" {
			name = p.Nick
		}
		isEnabled := p.Enabled || p.Enable == 1 || p.State == 1
		st.SeedProfiles = append(st.SeedProfiles, ESIMProfile{
			Name:    name,
			ICCID:   p.ICCID,
			State:   p.State,
			Enabled: isEnabled,
			IsSeed:  true,
		})
	}

	var lpa struct {
		ExtCardResource struct {
			NonVolatileMem *int64 `json:"non_volatile_mem"`
		} `json:"extCardResource"`
		Data struct {
			ExtCardResource struct {
				NonVolatileMem *int64 `json:"non_volatile_mem"`
			} `json:"extCardResource"`
		} `json:"data"`
	}
	if err := parseSectionJSON(sections["LPA_INFO2"], &lpa); err == nil {
		mem := lpa.ExtCardResource.NonVolatileMem
		if mem == nil {
			mem = lpa.Data.ExtCardResource.NonVolatileMem
		}
		if mem != nil {
			v := *mem
			st.FreeMemoryBytes = &v
			st.FreeMemoryDisplay = formatBytes(v)
		}
	}
	return st, nil
}

func formatBytes(b int64) string {
	if b >= 1024*1024 {
		return fmt.Sprintf("%.2f MiB", float64(b)/(1024*1024))
	}
	if b >= 1024 {
		return fmt.Sprintf("%.1f KiB", float64(b)/1024)
	}
	return fmt.Sprintf("%d B", b)
}

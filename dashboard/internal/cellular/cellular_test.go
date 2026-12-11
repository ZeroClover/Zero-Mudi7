package cellular

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"zero-mudi7/dashboard/internal/credentials"
	"zero-mudi7/dashboard/internal/crypto"
	"zero-mudi7/dashboard/internal/db"
	"zero-mudi7/dashboard/internal/events"
	"zero-mudi7/dashboard/internal/redact"
	"zero-mudi7/dashboard/internal/router"
)

const synthetic3CCBatch = `
===MODEM_INFO===
{"modems":[{"bus":"cpu","name":"RG650V","version":"QRM650V_TEST","sim_slot_num":2,"standby_type":1,"slot_support_esim":[2],"imei":[{"slot":1,"imei":"860000000000001"},{"slot":2,"imei":"860000000000002"}]}]}
===MODEM_STATUS===
{"modems":[{"bus":"cpu","slot_switch_enable":true,"current_sim_slot":2}]}
===SIM_STATUS===
{"sims":[{"slot":1,"bus":"cpu","iccid":"89010000000000000001","carrier":"CarrierA","name":"SIM1","status":7,"strength":4,"type":0,"technology":5,"apn":"internet"},{"slot":2,"bus":"cpu","iccid":"89010000000000000002","carrier":"CarrierB","name":"SIM2","status":7,"strength":4,"type":0,"technology":5,"apn":""}]}
===SIM_INFO===
{"sims":[{"slot":1,"iccid":"89010000000000000001","imsi":"001010000000001","mcc":"001","mnc":"01","phone_number":""},{"slot":2,"iccid":"89010000000000000002","imsi":"001010000000002","mcc":"001","mnc":"01","phone_number":"+15550100002"}]}
===CM_1===
{"cms":[{"slot":1,"status":8}]}
===CM_2===
{"cms":[{"slot":2,"status":7}]}
===NET_INFO===
{"networks":[{"slot":"2","bus":"cpu","network_mode":"NR5G","network_interface":"modem_cpu"}]}
===CELL_1===
{"bus":"cpu","slot":1,"network_type":4,"tac":"1A2B","cell_id":"0012345","signal":[{"ca":0,"network_type":4,"band":3,"bandwidth":20.0,"pci":12,"earfcn":1300,"rsrp":-92,"rsrq":-11,"rssi":-65,"sinr":10,"rscp":-32768,"ecio":-32768,"snr":-32768,"strength":4}]}
===CELL_2===
{"bus":"cpu","slot":2,"network_type":5,"tac":"100001","cell_id":"12345600C","signal":[{"ca":0,"network_type":5,"band":41,"bandwidth":60.0,"pci":101,"earfcn":500000,"rsrp":-83,"rsrq":-10,"rssi":-32768,"sinr":18,"rscp":-32768,"ecio":-32768,"snr":-32768,"strength":4},{"ca":1,"network_type":5,"band":28,"bandwidth":30.0,"pci":202,"earfcn":150000,"rsrp":-88,"rsrq":-12,"rssi":-32768,"sinr":-32768,"rscp":-32768,"ecio":-32768,"snr":-32768,"strength":3},{"ca":2,"network_type":5,"band":41,"bandwidth":100.0,"pci":101,"earfcn":510000,"rsrp":-85,"rsrq":-11,"rssi":-32768,"sinr":-32768,"rscp":-32768,"ecio":-32768,"snr":-32768,"strength":4}]}
===TRAFFIC===
{"traffic":[{"slot":2,"type":0,"traffic_total":"987654321"},{"slot":1,"type":0,"traffic_total":"284956"}]}
===WAN_SPEED===
{"speed_rx":1074790,"speed_tx":27175}
===IFACE_MODEM===
{"up":true,"uptime":24379,"l3_device":"rmnet_data1","proto":"rmnet","ipv4-address":[{"address":"10.0.0.10","mask":29}],"ipv6-address":[],"route":[{"target":"0.0.0.0","mask":0,"nexthop":"10.0.0.9"}],"dns-server":["10.0.0.1"]}
===FAILOVER===
{"result":{"failover_interval":300,"enable_switch":true,"esim2_enable":false,"slot_type":[{"type":0,"slot":1},{"type":0,"slot":2}],"current_sim":2,"slot_priority":[2,1]}}
`

func TestParseFastBatch3CCAndDerivedIDs(t *testing.T) {
	snap, err := ParseFastBatch(synthetic3CCBatch, 24, time.Unix(1700000000, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	if snap.CurrentSimSlot != 2 || snap.ModemName != "RG650V" {
		t.Fatalf("unexpected modem/slot: %+v", snap)
	}
	if snap.Slots[1].TotalBandwidthMHz != 190 {
		t.Fatalf("expected 190 MHz 3CC total, got %v", snap.Slots[1].TotalBandwidthMHz)
	}
	pcc := snap.Slots[1].Components[0]
	scc1 := snap.Slots[1].Components[1]
	if pcc.Role != "PCC" || pcc.BandLabel != "n41" || pcc.RSSI != nil || pcc.SINR == nil || *pcc.SINR != 18 {
		t.Fatalf("unexpected PCC: %+v", pcc)
	}
	if scc1.Role != "SCC" || scc1.BandLabel != "n28" || scc1.SINR != nil {
		t.Fatalf("expected sentinel -32768 mapped to nil on SCC1 SINR, got %+v", scc1)
	}
	if snap.Slots[1].TrafficTotalBytes != 987654321 || snap.Slots[0].TrafficTotalBytes != 284956 {
		t.Fatalf("unexpected FlexInt64 traffic parsing: %d / %d", snap.Slots[0].TrafficTotalBytes, snap.Slots[1].TrafficTotalBytes)
	}

	// LTE eNB ID (20/8) on Slot 1: 0x0012345 -> eNB = 0x123 = 291, sector = 0x45 = 69
	lteID := snap.Slots[0].DerivedCellID
	if lteID == nil || lteID.Technology != "LTE" || *lteID.ENBID != 0x123 || *lteID.SectorID != 0x45 {
		t.Fatalf("unexpected LTE derived ID: %+v", lteID)
	}
	// NR gNB ID default 24-bit on 0x12345600C -> gNB = 0x123456, nr_cell = 0x00C
	nr24 := snap.Slots[1].DerivedCellID
	if nr24 == nil || nr24.Technology != "NR5G" || nr24.GNBIDBits != 24 || *nr24.GNBID != 0x123456 || *nr24.NRCellID != 0x00C {
		t.Fatalf("unexpected NR 24-bit derived ID: %+v", nr24)
	}
	// NR gNB ID 28-bit split
	nr28 := ComputeDerivedCellID("12345600C", 5, 28)
	if nr28.GNBIDBits != 28 || *nr28.GNBID != (0x12345600C>>8) || *nr28.NRCellID != 0x0C {
		t.Fatalf("unexpected NR 28-bit derived ID: %+v", nr28)
	}
}

func TestQoSAndESIMParsers(t *testing.T) {
	// 5G SA
	sa := ParseQNWINFO(`+QNWINFO: "TDD NR5G","00101","NR5G BAND 41",500000`)
	ParseNR5GQoSInto(`+QNWCFG: "nr5g_qos",2,"internet",1,8`, &sa)
	ParseNR5GAMBRInto(`+QNWCFG: "nr5g_ambr","internet",6,4000,6,4000`, &sa)
	if sa.RAT != "NR5G-SA" || sa.Duplex != "TDD" || *sa.QFI != 1 || *sa.FiveQI != 8 || sa.AMBRLabel != "Session-AMBR" || sa.AMBRDownload != "4000 Mbps" {
		t.Fatalf("unexpected 5G SA QoS: %+v", sa)
	}

	// LTE / NSA Kbps decoding & multi-APN IMS filtering
	lte := ParseQNWINFO(`+QNWINFO: "FDD LTE","00101","LTE BAND 3",1300`)
	ParseLTEQoSInto(`+QNWCFG: "lte_qos",1,"data",9`, &lte)
	ParseLTEAMBRInto(`+QNWCFG: "lte_ambr","data",300000,150000`, &lte)
	if lte.RAT != "LTE" || *lte.QCI != 9 || lte.AMBRLabel != "APN-AMBR" || *lte.AMBRDownloadRaw != 300000 || lte.AMBRDownload != "300 Mbps" || lte.AMBRUpload != "150 Mbps" {
		t.Fatalf("unexpected LTE QoS: %+v", lte)
	}

	// Real-device multi-APN LTE output: skip "ims" even when listed first and format fractional Mbps
	lteMulti := ParseQNWINFO(`+QNWINFO: "TDD LTE","46000","LTE BAND 41",40936`)
	ParseLTEQoSInto("+QNWCFG: \"lte_qos\",6,\"ims\",5\n+QNWCFG: \"lte_qos\",5,\"cmhk\",9\nOK", &lteMulti)
	ParseLTEAMBRInto("+QNWCFG: \"lte_ambr\",\"ims\",256,256\n+QNWCFG: \"lte_ambr\",\"cmhk\",1668640,4302640\nOK", &lteMulti)
	if lteMulti.RAT != "LTE" || lteMulti.Duplex != "TDD" || lteMulti.APN != "cmhk" || *lteMulti.QCI != 9 || lteMulti.AMBRDownload != "1668.64 Mbps" || lteMulti.AMBRUpload != "4302.64 Mbps" {
		t.Fatalf("unexpected multi-APN LTE QoS: %+v", lteMulti)
	}

	// Sub-1000 Kbps LTE AMBR on a non-IMS data APN formats as Kbps
	lteLow := ParseQNWINFO(`+QNWINFO: "TDD LTE","46000","LTE BAND 41",40936`)
	ParseLTEQoSInto(`+QNWCFG: "lte_qos",5,"iot",9`, &lteLow)
	ParseLTEAMBRInto(`+QNWCFG: "lte_ambr","iot",256,128`, &lteLow)
	if lteLow.APN != "iot" || *lteLow.QCI != 9 || lteLow.AMBRDownload != "256 Kbps" || lteLow.AMBRUpload != "128 Kbps" {
		t.Fatalf("unexpected sub-1000 Kbps LTE AMBR: %+v", lteLow)
	}

	// IMS-only LTE and NR5G responses must never be published as data bearer QoS/AMBR
	lteIMSOnly := ParseQNWINFO(`+QNWINFO: "TDD LTE","46000","LTE BAND 41",40936`)
	ParseLTEQoSInto(`+QNWCFG: "lte_qos",6,"ims",5`, &lteIMSOnly)
	ParseLTEAMBRInto(`+QNWCFG: "lte_ambr","ims",256,256`, &lteIMSOnly)
	if lteIMSOnly.APN != "" || lteIMSOnly.QCI != nil || lteIMSOnly.AMBRDownload != "" || lteIMSOnly.AMBRUpload != "" {
		t.Fatalf("expected IMS-only LTE response to leave data QoS/AMBR empty, got %+v", lteIMSOnly)
	}

	// Cross-APN / IMS AMBR mismatch: if QoS matched "cmhk" but AMBR lacks "cmhk", AMBR stays empty
	lteMismatch := ParseQNWINFO(`+QNWINFO: "TDD LTE","46000","LTE BAND 41",40936`)
	ParseLTEQoSInto("+QNWCFG: \"lte_qos\",5,\"cmhk\",9\n+QNWCFG: \"lte_qos\",6,\"ims\",5\nOK", &lteMismatch)
	ParseLTEAMBRInto("+QNWCFG: \"lte_ambr\",\"ims\",256,256\n+QNWCFG: \"lte_ambr\",\"other\",500000,250000\nOK", &lteMismatch)
	if lteMismatch.APN != "cmhk" || *lteMismatch.QCI != 9 || lteMismatch.AMBRDownload != "" || lteMismatch.AMBRUpload != "" {
		t.Fatalf("expected mismatched/IMS AMBR not to leak onto cmhk data bearer, got %+v", lteMismatch)
	}

	// Multi-APN 5G SA prefers non-IMS data APN even when IMS appears first, and ignores mismatched AMBR
	saMulti := ParseQNWINFO(`+QNWINFO: "TDD NR5G","46000","NR5G BAND 41",533070`)
	ParseNR5GQoSInto("+QNWCFG: \"nr5g_qos\",1,\"ims\",1,5\n+QNWCFG: \"nr5g_qos\",2,\"cmhk\",1,8\nOK", &saMulti)
	ParseNR5GAMBRInto("+QNWCFG: \"nr5g_ambr\",\"ims\",1,256,1,256\n+QNWCFG: \"nr5g_ambr\",\"cmhk\",6,4000,6,4000\nOK", &saMulti)
	if saMulti.APN != "cmhk" || *saMulti.FiveQI != 8 || saMulti.AMBRDownload != "4000 Mbps" {
		t.Fatalf("unexpected multi-APN 5G SA QoS: %+v", saMulti)
	}
	saMismatch := ParseQNWINFO(`+QNWINFO: "TDD NR5G","46000","NR5G BAND 41",533070`)
	ParseNR5GQoSInto("+QNWCFG: \"nr5g_qos\",2,\"cmhk\",1,8\nOK", &saMismatch)
	ParseNR5GAMBRInto("+QNWCFG: \"nr5g_ambr\",\"ims\",1,256,1,256\nOK", &saMismatch)
	if saMismatch.APN != "cmhk" || *saMismatch.FiveQI != 8 || saMismatch.AMBRDownload != "" || saMismatch.AMBRUpload != "" {
		t.Fatalf("expected IMS-only NR5G AMBR not to leak onto cmhk data bearer, got %+v", saMismatch)
	}

	// Empty standby AT response
	empty := ParseQNWINFO("\r\nOK\r\n")
	if empty.RAT != "" {
		t.Fatalf("expected empty RAT on standby OK, got %+v", empty)
	}

	// eSIM with LPA memory vs absent LPA memory vs Physical-mode error & missing profile_list
	esimWithMem, err := ParseESIMResponse(`
===PROFILE_INFO===
{"result":{"eid":"89001012000001000000001234567890","iccid":"89010000000000000009","profile_list":[{"name":"Travel eSIM","iccid":"89010000000000000009","state":1}],"seed_profile_list":[{"name":"Seed","iccid":"89010000000000000008","state":0}]}}
===LPA_INFO2===
{"extCardResource":{"non_volatile_mem":262144}}
`, true, time.Now().UTC())
	if err != nil {
		t.Fatalf("ParseESIMResponse with memory failed: %v", err)
	}
	if esimWithMem.FreeMemoryDisplay != "256.0 KiB" || len(esimWithMem.Profiles) != 1 || len(esimWithMem.SeedProfiles) != 1 {
		t.Fatalf("unexpected eSIM with memory: %+v", esimWithMem)
	}

	esimNoMem, err := ParseESIMResponse(`
===PROFILE_INFO===
{"result":{"eid":"89001012000001000000001234567890","profile_list":[]}}
===LPA_INFO2===
`, true, time.Now().UTC())
	if err != nil {
		t.Fatalf("ParseESIMResponse confirmed empty profile_list failed: %v", err)
	}
	if esimNoMem.FreeMemoryDisplay != "Unavailable" || esimNoMem.FreeMemoryBytes != nil || len(esimNoMem.Profiles) != 0 {
		t.Fatalf("expected Unavailable free memory and 0 profiles when confirmed empty, got %+v", esimNoMem)
	}

	// Physical mode on GL-E5800 4.10.4 returns err_code 20002057 without profile_list -> must error (fail closed)
	if _, err := ParseESIMResponse(`
===PROFILE_INFO===
{"result":{"err_code":20002057,"err_msg":"Curl request failed"}}
===LPA_INFO2===
`, true, time.Now().UTC()); err == nil {
		t.Fatal("expected ParseESIMResponse to return error on err_code 20002057")
	}

	// Missing profile_list (even with err_code 0) -> must error
	if _, err := ParseESIMResponse(`
===PROFILE_INFO===
{"result":{"eid":"89001012000001000000001234567890"}}
===LPA_INFO2===
`, true, time.Now().UTC()); err == nil {
		t.Fatal("expected ParseESIMResponse to return error when profile_list is omitted")
	}

	// Explicit null profile_list -> must error
	if _, err := ParseESIMResponse(`
===PROFILE_INFO===
{"result":{"eid":"89001012000001000000001234567890","profile_list":null}}
===LPA_INFO2===
`, true, time.Now().UTC()); err == nil {
		t.Fatal("expected ParseESIMResponse to return error when profile_list is null")
	}
}

func TestControlSwitchSIMAndStandbySlotType(t *testing.T) {
	var mu sync.Mutex
	var recordedCmds []string
	slotType2 := 0
	activeSlot := 1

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
	defer func() { _ = ln.Close() }()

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
							mu.Lock()
							recordedCmds = append(recordedCmds, payload.Cmd)
							if strings.Contains(payload.Cmd, "set_feature_config") && strings.Contains(payload.Cmd, `"current_sim":2`) {
								activeSlot = 2
							}
							if strings.Contains(payload.Cmd, "set_slot_type") && strings.Contains(payload.Cmd, `"type":1`) {
								slotType2 = 1
							}
							curSlot := activeSlot
							curType2 := slotType2
							mu.Unlock()

							var resp string
							switch {
							case strings.Contains(payload.Cmd, "===MS==="):
								resp = "===MS===\n{\"modems\":[{\"current_sim_slot\":" + strconv.Itoa(curSlot) + "}]}\n===CM===\n{\"cms\":[{\"slot\":" + strconv.Itoa(curSlot) + ",\"status\":7}]}\n"
							case strings.Contains(payload.Cmd, "===FAILOVER==="):
								// Slot 2 CM remains standby (status 8) while Slot 1 holds active data!
								resp = "===FAILOVER===\n{\"result\":{\"slot_type\":[{\"slot\":1,\"type\":0},{\"slot\":2,\"type\":" + strconv.Itoa(curType2) + "}]}}\n===CM2===\n{\"cms\":[{\"slot\":2,\"status\":8}]}\n"
							case strings.Contains(payload.Cmd, "===PROFILE_INFO==="):
								resp = "===PROFILE_INFO===\n{\"result\":{\"eid\":\"8904\",\"profile_list\":[]}}\n===LPA_INFO2===\n"
							case strings.Contains(payload.Cmd, "===MODEM_INFO==="):
								resp = synthetic3CCBatch
							case strings.Contains(payload.Cmd, "get_all_config"):
								resp = `{"slot_feature":{"s1_bcpu_p0133_v2c7c":{"network_mode":"NR5G"},"bcpu_p0133_v2c7c":{"failover":{"enable_switch":true,"current_sim":1}}}}`
							case strings.Contains(payload.Cmd, "set_feature_config"):
								resp = `{"ok":true,"changed":true}`
							}
							_, _ = ch.Write([]byte(resp))
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
							return
						}
					}()
				}
			}(conn)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "cell-test-key")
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
	conn, _ := router.NewConnector(sqlDB, credSvc, broker, red, logger, router.ConnectorConfig{
		KeepaliveInterval:    time.Second,
		KeepaliveTimeout:     time.Second,
		StandbyProbeInterval: time.Second,
		DialTimeout:          time.Second,
		SwitchGraceWindow:    2 * time.Second,
		SwitchPollInterval:   30 * time.Millisecond,
		FailbackThreshold:    2,
	})
	_, _ = conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: c1.ID, Enabled: true}})
	sched := router.NewScheduler(conn, broker, router.SchedulerConfig{})
	col := NewCollector(conn, sched, broker, red)

	// Confirm standby Slot 2 eSIM mode toggle while Slot 1 holds active data
	ch, unsub := broker.Subscribe()
	defer unsub()

	if err := col.SetSlotType(context.Background(), SlotTypeRequest{Slot: 2, Type: 1, Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	var gotSwitchEvent bool
	for time.Now().Before(deadline) && !gotSwitchEvent {
		select {
		case msg := <-ch:
			if strings.Contains(string(msg), "event: cellular.switch") && strings.Contains(string(msg), `"ok":true`) {
				gotSwitchEvent = true
			}
		case <-time.After(50 * time.Millisecond):
		}
	}
	if !gotSwitchEvent {
		t.Fatal("expected standby set_slot_type to complete without requiring Slot 2 cm_get_status==7")
	}

	// Test SwitchDataSIM with PinPriority=true
	if err := col.SwitchDataSIM(context.Background(), SwitchSIMRequest{TargetSlot: 2, PinPriority: true, Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	gotSwitchEvent = false
	for time.Now().Before(deadline) && !gotSwitchEvent {
		select {
		case msg := <-ch:
			if strings.Contains(string(msg), "event: cellular.switch") && strings.Contains(string(msg), `"manual_switch"`) && strings.Contains(string(msg), `"ok":true`) {
				gotSwitchEvent = true
			}
		case <-time.After(50 * time.Millisecond):
		}
	}
	if !gotSwitchEvent {
		t.Fatal("expected SIM switch completion event")
	}

	mu.Lock()
	joined := strings.Join(recordedCmds, "\n")
	mu.Unlock()
	if !strings.Contains(joined, `set_slot_priority_config '{"bus":"cpu","slot_priority":[2,1]}'`) {
		t.Fatalf("expected set_slot_priority_config payload, got:\n%s", joined)
	}
	if !strings.Contains(joined, `set_feature_config '{"location_id":"bcpu_p0133_v2c7c","bus":"cpu","data":{"failover":{"current_sim":2}}}'`) {
		t.Fatalf("expected set_feature_config SIM switch payload, got:\n%s", joined)
	}
}

func TestParseQNWINFOMultiLineNSAAndInvalidBatchRejection(t *testing.T) {
	// LTE anchor line before NR5G line must still report NR5G-NSA
	nsaOut := `+QNWINFO: "FDD LTE","00101","LTE BAND 3",1650
+QNWINFO: "TDD NR5G","00101","NR5G BAND 78",620000`
	info := ParseQNWINFO(nsaOut)
	if info.RAT != "NR5G-NSA" || info.Band != "NR5G BAND 78" {
		t.Fatalf("expected NR5G-NSA from LTE-first multi-line QNWINFO, got %+v", info)
	}

	// Empty or partial ubus-error batch (including missing FAILOVER or modem/sim status) must fail instead of returning Available=true
	emptyRaw := "===MODEM_INFO===\n===MODEM_STATUS===\n===SIM_STATUS===\n"
	if _, err := ParseFastBatch(emptyRaw, 24, time.Now().UTC()); err == nil {
		t.Fatal("expected ParseFastBatch to reject empty telemetry batch")
	}
	partialNoFailover := "===MODEM_INFO===\n{\"modems\":[{\"name\":\"RG650V\"}]}\n===MODEM_STATUS===\n{\"modems\":[{\"current_sim_slot\":1}]}\n===SIM_STATUS===\n{\"sims\":[{\"slot\":1,\"iccid\":\"89010000000000000001\",\"status\":7}]}\n===SIM_INFO===\n{\"sims\":[{\"slot\":1,\"phone_number\":\"\"}]}\n"
	if _, err := ParseFastBatch(partialNoFailover, 24, time.Now().UTC()); err == nil {
		t.Fatal("expected ParseFastBatch to reject partial batch missing FAILOVER")
	}
	errorFailover := partialNoFailover + "===FAILOVER===\n{\"error\":\"unavailable\"}\n"
	if _, err := ParseFastBatch(errorFailover, 24, time.Now().UTC()); err == nil {
		t.Fatal("expected ParseFastBatch to reject FAILOVER JSON error object lacking result")
	}
	missingEnableSwitch := partialNoFailover + "===FAILOVER===\n{\"result\":{\"current_sim\":1}}\n"
	if _, err := ParseFastBatch(missingEnableSwitch, 24, time.Now().UTC()); err == nil {
		t.Fatal("expected ParseFastBatch to reject FAILOVER result missing enable_switch")
	}
	missingSimInfo := "===MODEM_STATUS===\n{\"modems\":[{\"current_sim_slot\":1}]}\n===SIM_STATUS===\n{\"sims\":[{\"slot\":1,\"iccid\":\"89010000000000000001\",\"status\":7}]}\n===SIM_INFO===\nubus timeout\n===FAILOVER===\n{\"result\":{\"enable_switch\":false,\"current_sim\":1}}\n"
	if _, err := ParseFastBatch(missingSimInfo, 24, time.Now().UTC()); err == nil {
		t.Fatal("expected ParseFastBatch to reject batch with failed SIM_INFO section")
	}
	emptySimInfo := "===MODEM_STATUS===\n{\"modems\":[{\"current_sim_slot\":1}]}\n===SIM_STATUS===\n{\"sims\":[{\"slot\":1,\"iccid\":\"89010000000000000001\",\"status\":7}]}\n===SIM_INFO===\n{\"sims\":[]}\n===FAILOVER===\n{\"result\":{\"enable_switch\":false,\"current_sim\":1}}\n"
	if _, err := ParseFastBatch(emptySimInfo, 24, time.Now().UTC()); err == nil {
		t.Fatal("expected ParseFastBatch to reject empty SIM_INFO array when registered SIM is present")
	}
	partialSimInfo := "===MODEM_STATUS===\n{\"modems\":[{\"current_sim_slot\":1}]}\n===SIM_STATUS===\n{\"sims\":[{\"slot\":1,\"iccid\":\"89010000000000000001\",\"status\":7},{\"slot\":2,\"iccid\":\"89010000000000000002\",\"status\":7}]}\n===SIM_INFO===\n{\"sims\":[{\"slot\":1,\"phone_number\":\"+15550100001\"}]}\n===FAILOVER===\n{\"result\":{\"enable_switch\":false,\"current_sim\":1}}\n"
	if _, err := ParseFastBatch(partialSimInfo, 24, time.Now().UTC()); err == nil {
		t.Fatal("expected ParseFastBatch to reject partial SIM_INFO missing registered Slot 2")
	}

	// Multiple default routes collect both IPv4 & IPv6 gateways
	batch := `
===MODEM_STATUS===
{"modems":[{"slot_switch_enable":true,"current_sim_slot":1}]}
===SIM_STATUS===
{"sims":[{"slot":1,"iccid":"89010000000000000001","status":7}]}
===SIM_INFO===
{"sims":[{"slot":1,"iccid":"89010000000000000001","phone_number":""}]}
===IFACE_MODEM===
{"up":true,"uptime":120,"l3_device":"rmnet_mhi0","proto":"qmi","ipv4-address":[{"address":"10.0.0.2","mask":30}],"ipv6-address":[{"address":"2001:db8::2","mask":64}],"route":[{"target":"0.0.0.0","mask":0,"nexthop":"10.0.0.1"},{"target":"::","mask":0,"nexthop":"fe80::1"}],"dns-server":["1.1.1.1"]}
===FAILOVER===
{"result":{"failover_interval":300,"enable_switch":false,"esim2_enable":false,"current_sim":1,"slot_priority":[1,2],"slot_type":[{"slot":1,"type":0},{"slot":2,"type":0}]}}
`
	snap, err := ParseFastBatch(batch, 24, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if snap.Network == nil || len(snap.Network.Gateways) != 2 || snap.Network.Gateways[1] != "fe80::1" {
		t.Fatalf("expected both IPv4 and IPv6 gateways, got %+v", snap.Network)
	}
}

func TestPinPriorityTransportDropSkipRedundantSwitchAndSupersededOutcome(t *testing.T) {
	var mu sync.Mutex
	var recorded []string
	var dropOnPrio atomic.Bool
	var pinAutoSwitches atomic.Bool
	activeSlot := 1

	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
	}
	srvCfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer func() { _ = nc.Close() }()
				_, chans, reqs, err := ssh.NewServerConn(nc, srvCfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nch := range chans {
					ch, reqs2, _ := nch.Accept()
					go func() {
						defer func() { _ = ch.Close() }()
						for r := range reqs2 {
							if r.Type != "exec" {
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
								continue
							}
							var p struct{ Cmd string }
							_ = ssh.Unmarshal(r.Payload, &p)
							if r.WantReply {
								_ = r.Reply(true, nil)
							}
							mu.Lock()
							recorded = append(recorded, p.Cmd)
							if strings.Contains(p.Cmd, "set_slot_priority_config") {
								if pinAutoSwitches.Load() {
									activeSlot = 2
								}
								if dropOnPrio.Swap(false) {
									activeSlot = 2
									mu.Unlock()
									_ = ch.Close()
									_ = nc.Close()
									return
								}
							}
							if strings.Contains(p.Cmd, "set_feature_config") && strings.Contains(p.Cmd, `"current_sim":2`) {
								activeSlot = 2
							}
							cur := activeSlot
							mu.Unlock()

							var resp string
							switch {
							case strings.Contains(p.Cmd, "===MS==="):
								resp = "===MS===\n{\"modems\":[{\"current_sim_slot\":" + strconv.Itoa(cur) + "}]}\n===CM===\n{\"cms\":[{\"slot\":" + strconv.Itoa(cur) + ",\"status\":7}]}\n"
							case strings.Contains(p.Cmd, "===MODEM_INFO==="):
								resp = synthetic3CCBatch
							case strings.Contains(p.Cmd, "get_all_config"):
								resp = `{"slot_feature":{"bcpu_p0133_v2c7c":{"failover":{"enable_switch":true,"current_sim":1}}}}`
							case strings.Contains(p.Cmd, "set_feature_config"):
								resp = `{"ok":true,"changed":true}`
							}
							if resp != "" {
								_, _ = ch.Write([]byte(resp))
							}
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
							return
						}
					}()
				}
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "pin-test")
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
	conn, _ := router.NewConnector(sqlDB, credSvc, broker, red, logger, router.ConnectorConfig{
		KeepaliveInterval:    time.Second,
		KeepaliveTimeout:     time.Second,
		StandbyProbeInterval: time.Second,
		DialTimeout:          time.Second,
		SwitchGraceWindow:    2 * time.Second,
		SwitchPollInterval:   30 * time.Millisecond,
		FailbackThreshold:    2,
	})
	_, _ = conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: c1.ID, Enabled: true}})
	sched := router.NewScheduler(conn, broker, router.SchedulerConfig{})
	col := NewCollector(conn, sched, broker, red)

	// 1. If set_slot_priority_config already switched active slot -> skip redundant set_feature_config
	pinAutoSwitches.Store(true)
	out1, err := col.SwitchDataSIMAndWait(context.Background(), SwitchSIMRequest{TargetSlot: 2, PinPriority: true, Confirmed: true})
	if err != nil || !out1.OK {
		t.Fatalf("expected pin-only switch to succeed, got out=%+v err=%v", out1, err)
	}
	mu.Lock()
	for _, cmd := range recorded {
		if strings.Contains(cmd, "set_feature_config") {
			mu.Unlock()
			t.Fatalf("expected redundant set_feature_config to be skipped when priority pin activated target slot")
		}
	}
	recorded = nil
	activeSlot = 1
	pinAutoSwitches.Store(false)
	mu.Unlock()

	// 2. If set_slot_priority_config drops SSH transport mid-call -> enter grace window & succeed
	dropOnPrio.Store(true)
	out2, err := col.SwitchDataSIMAndWait(context.Background(), SwitchSIMRequest{TargetSlot: 2, PinPriority: true, Confirmed: true})
	if err != nil || !out2.OK {
		t.Fatalf("expected transport drop during set_slot_priority_config to enter grace window and succeed, got out=%+v err=%v", out2, err)
	}

	// 3. Superseded SwitchDataSIMAndWait must report ErrorCode == "switch_superseded"
	ch1, err := col.startSwitchDataSIM(context.Background(), SwitchSIMRequest{TargetSlot: 1, Confirmed: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	ch2, err := col.startSwitchDataSIM(context.Background(), SwitchSIMRequest{TargetSlot: 2, Confirmed: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	supOut := <-ch1
	if supOut.OK || !supOut.Superseded || supOut.ErrorCode != "switch_superseded" {
		t.Fatalf("expected Superseded=true and ErrorCode=switch_superseded, got %+v", supOut)
	}
	if out2 := <-ch2; !out2.OK {
		t.Fatalf("expected second switch to complete before step 4, got %+v", out2)
	}

	// 4. PollFast must drop stale cached QoS immediately when CurrentSimSlot changes
	col.mu.Lock()
	col.lastSlot = 1
	col.lastRAT = "NR5G"
	col.qos = &QoSInfo{RAT: "NR5G-SA", AMBRDownload: "4000 Mbps"}
	col.mu.Unlock()
	snapSwitched, err := col.PollFast(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snapSwitched.QoS != nil {
		t.Fatalf("expected stale QoS from slot 1 to be cleared immediately upon slot change to slot %d, got %+v", snapSwitched.CurrentSimSlot, snapSwitched.QoS)
	}
}

func TestSwitchDispatchBoundedWithoutCallerDeadline(t *testing.T) {
	var stallSessions atomic.Bool
	stallSessions.Store(true)

	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
	}
	srvCfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer func() { _ = nc.Close() }()
				_, chans, reqs, err := ssh.NewServerConn(nc, srvCfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nch := range chans {
					if stallSessions.Load() {
						time.Sleep(2 * time.Second)
						continue
					}
					ch, reqs2, _ := nch.Accept()
					go func() {
						defer func() { _ = ch.Close() }()
						for r := range reqs2 {
							if r.Type == "exec" {
								if r.WantReply {
									_ = r.Reply(true, nil)
								}
								_, _ = ch.Write([]byte("===MS===\n{\"modems\":[{\"current_sim_slot\":2}]}\n===CM===\n{\"cms\":[{\"slot\":2,\"status\":7}]}\n"))
								_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
								return
							}
						}
					}()
				}
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "dispatch-bound-test")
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
	conn, _ := router.NewConnector(sqlDB, credSvc, broker, red, logger, router.ConnectorConfig{
		KeepaliveInterval:    time.Second,
		KeepaliveTimeout:     time.Second,
		StandbyProbeInterval: time.Second,
		DialTimeout:          time.Second,
		SwitchGraceWindow:    300 * time.Millisecond,
		SwitchPollInterval:   30 * time.Millisecond,
		FailbackThreshold:    2,
	})
	_, _ = conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: c1.ID, Enabled: true}})
	sched := router.NewScheduler(conn, broker, router.SchedulerConfig{})
	col := NewCollector(conn, sched, broker, red)
	col.SetSwitchDispatchTimeout(150 * time.Millisecond)
	col.mu.Lock()
	col.failoverLocationID = "bcpu_p0133_v2c7c"
	col.mu.Unlock()

	start := time.Now()
	if err := col.SwitchDataSIM(context.Background(), SwitchSIMRequest{TargetSlot: 2, Confirmed: true}); err != nil {
		t.Fatalf("expected uncertain dispatch timeout to enter grace window even with context.Background(), got err=%v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("SwitchDataSIM held modem mutex past bounded dispatch timeout: %v", elapsed)
	}
	stallSessions.Store(false)
}

func TestPollSlowQoSDiscardsStaleResultOnBearerChange(t *testing.T) {
	var mu sync.Mutex
	activeSlot := 1
	qnwEntered := make(chan struct{}, 1)
	releaseSlot1 := make(chan struct{})

	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
	}
	srvCfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer func() { _ = nc.Close() }()
				_, chans, reqs, err := ssh.NewServerConn(nc, srvCfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nch := range chans {
					ch, reqs2, _ := nch.Accept()
					go func() {
						defer func() { _ = ch.Close() }()
						for r := range reqs2 {
							if r.Type != "exec" {
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
								continue
							}
							var p struct{ Cmd string }
							_ = ssh.Unmarshal(r.Payload, &p)
							if r.WantReply {
								_ = r.Reply(true, nil)
							}
							mu.Lock()
							cur := activeSlot
							mu.Unlock()
							var resp string
							switch {
							case strings.Contains(p.Cmd, "===MODEM_INFO==="):
								resp = "===MODEM_STATUS===\n{\"modems\":[{\"slot_switch_enable\":true,\"current_sim_slot\":" + strconv.Itoa(cur) + "}]}\n" +
									"===SIM_STATUS===\n{\"sims\":[{\"slot\":1,\"iccid\":\"89010000000000000001\",\"status\":7,\"type\":0,\"technology\":5},{\"slot\":2,\"iccid\":\"89010000000000000002\",\"status\":7,\"type\":0,\"technology\":4}]}\n" +
									"===SIM_INFO===\n{\"sims\":[{\"slot\":1,\"phone_number\":\"+15550100001\"},{\"slot\":2,\"phone_number\":\"+15550100002\"}]}\n" +
									"===FAILOVER===\n{\"result\":{\"enable_switch\":false,\"current_sim\":" + strconv.Itoa(cur) + "}}\n"
							case strings.Contains(p.Cmd, "AT+QNWINFO"):
								if strings.Contains(p.Cmd, "-U 1") {
									select {
									case qnwEntered <- struct{}{}:
									default:
									}
									<-releaseSlot1
									resp = `+QNWINFO: "TDD NR5G","00101","NR5G BAND 41",500000`
								} else {
									resp = `+QNWINFO: "FDD LTE","00101","LTE BAND 3",1300`
								}
							case strings.Contains(p.Cmd, "nr5g_ambr"):
								resp = `+QNWCFG: "nr5g_ambr","internet",6,4000,6,4000`
							case strings.Contains(p.Cmd, "lte_ambr"):
								resp = `+QNWCFG: "lte_ambr","data",500,200`
							}
							if resp != "" {
								_, _ = ch.Write([]byte(resp))
							}
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
							return
						}
					}()
				}
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "qos-epoch-test")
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
	conn, _ := router.NewConnector(sqlDB, credSvc, broker, red, logger, router.DefaultConnectorConfig(10))
	_, _ = conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: c1.ID, Enabled: true}})
	sched := router.NewScheduler(conn, broker, router.SchedulerConfig{})
	col := NewCollector(conn, sched, broker, red)

	// Start fast poll on Slot 1 (triggers async Slot 1 PollSlowQoS which blocks inside AT+QNWINFO)
	if _, err := col.PollFast(context.Background()); err != nil {
		t.Fatal(err)
	}
	<-qnwEntered

	// While Slot 1 PollSlowQoS is in-flight, bearer switches to Slot 2!
	mu.Lock()
	activeSlot = 2
	mu.Unlock()
	if _, err := col.PollFast(context.Background()); err != nil {
		t.Fatal(err)
	}
	close(releaseSlot1)

	// PollSlowQoS must discard Slot 1's NR5G-SA / 4000 Mbps result and re-poll Slot 2's LTE / 500 Kbps
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snap := col.CurrentSnapshot(24)
		if snap.QoS != nil && snap.QoS.RAT == "LTE" && snap.QoS.AMBRDownload == "500 Kbps" {
			return
		}
		if snap.QoS != nil && snap.QoS.RAT == "NR5G-SA" {
			t.Fatalf("stale Slot 1 NR5G-SA QoS leaked onto Slot 2 snapshot: %+v", snap.QoS)
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for Slot 2 LTE QoS, final snap=%+v", col.CurrentSnapshot(24))
}

func TestPollSlowQoSSkipsBeforeFirstBearerDiscoveryAndPreventsWrongSlotQoS(t *testing.T) {
	var qnwCalls atomic.Int32

	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
	}
	srvCfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer func() { _ = nc.Close() }()
				_, chans, reqs, err := ssh.NewServerConn(nc, srvCfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nch := range chans {
					ch, reqs2, _ := nch.Accept()
					go func() {
						defer func() { _ = ch.Close() }()
						for r := range reqs2 {
							if r.Type != "exec" {
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
								continue
							}
							var p struct{ Cmd string }
							_ = ssh.Unmarshal(r.Payload, &p)
							if r.WantReply {
								_ = r.Reply(true, nil)
							}
							var resp string
							switch {
							case strings.Contains(p.Cmd, "===MODEM_INFO==="):
								resp = "===MODEM_STATUS===\n{\"modems\":[{\"slot_switch_enable\":true,\"current_sim_slot\":2}]}\n" +
									"===SIM_STATUS===\n{\"sims\":[{\"slot\":1,\"iccid\":\"89010000000000000001\",\"status\":7,\"type\":0,\"technology\":5},{\"slot\":2,\"iccid\":\"89010000000000000002\",\"status\":7,\"type\":0,\"technology\":4}]}\n" +
									"===SIM_INFO===\n{\"sims\":[{\"slot\":1,\"phone_number\":\"+15550100001\"},{\"slot\":2,\"phone_number\":\"+15550100002\"}]}\n" +
									"===FAILOVER===\n{\"result\":{\"enable_switch\":false,\"current_sim\":2}}\n"
							case strings.Contains(p.Cmd, "AT+QNWINFO"):
								qnwCalls.Add(1)
								if strings.Contains(p.Cmd, "-U 1") {
									resp = `+QNWINFO: "TDD NR5G","00101","NR5G BAND 41",500000`
								} else {
									resp = `+QNWINFO: "FDD LTE","00101","LTE BAND 3",1300`
								}
							case strings.Contains(p.Cmd, "nr5g_ambr"):
								resp = `+QNWCFG: "nr5g_ambr","internet",6,4000,6,4000`
							case strings.Contains(p.Cmd, "lte_ambr"):
								resp = `+QNWCFG: "lte_ambr","data",500,200`
							}
							if resp != "" {
								_, _ = ch.Write([]byte(resp))
							}
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
							return
						}
					}()
				}
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "qos-startup-guard")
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
	conn, _ := router.NewConnector(sqlDB, credSvc, broker, red, logger, router.DefaultConnectorConfig(10))
	_, _ = conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: c1.ID, Enabled: true}})
	sched := router.NewScheduler(conn, broker, router.SchedulerConfig{})
	col := NewCollector(conn, sched, broker, red)

	// 1. PollSlowQoS before first bearer discovery (snapshot == nil) must skip without defaulting to slot 1.
	got, err := col.PollSlowQoS(context.Background())
	if err != nil || got != nil {
		t.Fatalf("expected nil,nil when active slot is unknown, got (%+v, %v)", got, err)
	}
	if calls := qnwCalls.Load(); calls != 0 {
		t.Fatalf("expected 0 AT+QNWINFO invocations before bearer discovery, got %d", calls)
	}

	// 2. Even if stale slot-1 QoS is present with lastSlot == 0, first PollFast on slot 2 must drop it and re-poll slot 2.
	col.mu.Lock()
	col.qos = &QoSInfo{RAT: "NR5G-SA", AMBRDownload: "4000 Mbps"}
	col.qosSlot = 1
	col.mu.Unlock()

	snap, err := col.PollFast(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snap.CurrentSimSlot != 2 {
		t.Fatalf("expected CurrentSimSlot 2, got %d", snap.CurrentSimSlot)
	}
	if snap.QoS != nil {
		t.Fatalf("expected mismatched slot-1 QoS to be dropped on first slot-2 PollFast, got %+v", snap.QoS)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		cur := col.CurrentSnapshot(24)
		if cur.QoS != nil && cur.QoS.RAT == "LTE" && cur.QoS.AMBRDownload == "500 Kbps" {
			return
		}
		if cur.QoS != nil && cur.QoS.RAT == "NR5G-SA" {
			t.Fatalf("slot-1 NR5G-SA QoS leaked onto slot-2 snapshot: %+v", cur.QoS)
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for slot-2 LTE QoS, final snap=%+v", col.CurrentSnapshot(24))
}

func TestPollSlowQoSRecoversFromInitialIMSOnlyOnEmptySIMAPN(t *testing.T) {
	var dataPDNUp atomic.Bool

	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
	}
	srvCfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer func() { _ = nc.Close() }()
				_, chans, reqs, err := ssh.NewServerConn(nc, srvCfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nch := range chans {
					ch, reqs2, _ := nch.Accept()
					go func() {
						defer func() { _ = ch.Close() }()
						for r := range reqs2 {
							if r.Type != "exec" {
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
								continue
							}
							var p struct{ Cmd string }
							_ = ssh.Unmarshal(r.Payload, &p)
							if r.WantReply {
								_ = r.Reply(true, nil)
							}
							var resp string
							switch {
							case strings.Contains(p.Cmd, "===MODEM_INFO==="):
								resp = "===MODEM_STATUS===\n{\"modems\":[{\"slot_switch_enable\":false,\"current_sim_slot\":2}]}\n" +
									"===SIM_STATUS===\n{\"sims\":[{\"slot\":1,\"iccid\":\"89010000000000000001\",\"status\":7,\"type\":0,\"technology\":5,\"apn\":\"cmhk\"},{\"slot\":2,\"iccid\":\"89010000000000000002\",\"status\":7,\"type\":0,\"technology\":4,\"apn\":\"\"}]}\n" +
									"===SIM_INFO===\n{\"sims\":[{\"slot\":1,\"phone_number\":\"+15550100001\"},{\"slot\":2,\"phone_number\":\"+15550100002\"}]}\n" +
									"===FAILOVER===\n{\"result\":{\"enable_switch\":false,\"current_sim\":2}}\n"
							case strings.Contains(p.Cmd, "AT+QNWINFO"):
								resp = `+QNWINFO: "TDD LTE","46000","LTE BAND 41",40936`
							case strings.Contains(p.Cmd, "lte_qos"):
								if dataPDNUp.Load() {
									resp = "+QNWCFG: \"lte_qos\",6,\"ims\",5\n+QNWCFG: \"lte_qos\",5,\"cmhk\",9\nOK"
								} else {
									resp = "+QNWCFG: \"lte_qos\",6,\"ims\",5\nOK"
								}
							case strings.Contains(p.Cmd, "lte_ambr"):
								if dataPDNUp.Load() {
									resp = "+QNWCFG: \"lte_ambr\",\"ims\",256,256\n+QNWCFG: \"lte_ambr\",\"cmhk\",1668640,4302640\nOK"
								} else {
									resp = "+QNWCFG: \"lte_ambr\",\"ims\",256,256\nOK"
								}
							}
							if resp != "" {
								_, _ = ch.Write([]byte(resp))
							}
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
							return
						}
					}()
				}
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "ims-latch-test")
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
	conn, _ := router.NewConnector(sqlDB, credSvc, broker, red, logger, router.DefaultConnectorConfig(10))
	_, _ = conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: c1.ID, Enabled: true}})
	sched := router.NewScheduler(conn, broker, router.SchedulerConfig{})
	col := NewCollector(conn, sched, broker, red)

	// Phase 1: Slot 2 has empty SIM_STATUS.apn and only IMS is registered in AT QoS/AMBR.
	if _, err := col.PollFast(context.Background()); err != nil {
		t.Fatal(err)
	}
	qos1, err := col.PollSlowQoS(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if qos1.APN != "" || qos1.QCI != nil || qos1.AMBRDownload != "" || qos1.AMBRUpload != "" {
		t.Fatalf("expected IMS-only phase to leave data QoS/AMBR empty, got %+v", qos1)
	}
	snap1, err := col.PollFast(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snap1.Slots[1].APN != "" {
		t.Fatalf("expected Slot 2 APN not to latch onto ims, got %q", snap1.Slots[1].APN)
	}

	// Phase 2: Internet PDN ("cmhk") comes up alongside "ims"; subsequent poll must pick "cmhk".
	dataPDNUp.Store(true)
	qos2, err := col.PollSlowQoS(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if qos2.APN != "cmhk" || qos2.QCI == nil || *qos2.QCI != 9 || qos2.AMBRDownload != "1668.64 Mbps" || qos2.AMBRUpload != "4302.64 Mbps" {
		t.Fatalf("expected data PDN recovery to report cmhk QCI 9 and 1668.64/4302.64 Mbps, got %+v", qos2)
	}
	snap2, err := col.PollFast(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snap2.Slots[1].APN != "cmhk" {
		t.Fatalf("expected Slot 2 APN backfill to report cmhk once data PDN is up, got %q", snap2.Slots[1].APN)
	}
}

func TestPollSlowQoSRejectsMismatchedAPNWhenActiveAPNKnown(t *testing.T) {
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
	}
	srvCfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer func() { _ = nc.Close() }()
				_, chans, reqs, err := ssh.NewServerConn(nc, srvCfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nch := range chans {
					ch, reqs2, _ := nch.Accept()
					go func() {
						defer func() { _ = ch.Close() }()
						for r := range reqs2 {
							if r.Type != "exec" {
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
								continue
							}
							var p struct{ Cmd string }
							_ = ssh.Unmarshal(r.Payload, &p)
							if r.WantReply {
								_ = r.Reply(true, nil)
							}
							var resp string
							switch {
							case strings.Contains(p.Cmd, "===MODEM_INFO==="):
								resp = "===MODEM_STATUS===\n{\"modems\":[{\"slot_switch_enable\":false,\"current_sim_slot\":1}]}\n" +
									"===SIM_STATUS===\n{\"sims\":[{\"slot\":1,\"iccid\":\"89010000000000000001\",\"status\":7,\"type\":0,\"technology\":4,\"apn\":\"cmhk\"}]}\n" +
									"===SIM_INFO===\n{\"sims\":[{\"slot\":1,\"phone_number\":\"+15550100001\"}]}\n" +
									"===FAILOVER===\n{\"result\":{\"enable_switch\":false,\"current_sim\":1}}\n"
							case strings.Contains(p.Cmd, "AT+QNWINFO"):
								resp = `+QNWINFO: "TDD LTE","46000","LTE BAND 41",40936`
							case strings.Contains(p.Cmd, "lte_qos"):
								resp = "+QNWCFG: \"lte_qos\",6,\"ims\",5\nOK"
							case strings.Contains(p.Cmd, "lte_ambr"):
								resp = `+QNWCFG: "lte_ambr","enterprise",500000,250000`
							}
							if resp != "" {
								_, _ = ch.Write([]byte(resp))
							}
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
							return
						}
					}()
				}
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "known-apn-test")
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
	conn, _ := router.NewConnector(sqlDB, credSvc, broker, red, logger, router.DefaultConnectorConfig(10))
	_, _ = conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: c1.ID, Enabled: true}})
	sched := router.NewScheduler(conn, broker, router.SchedulerConfig{})
	col := NewCollector(conn, sched, broker, red)

	if _, err := col.PollFast(context.Background()); err != nil {
		t.Fatal(err)
	}
	qos, err := col.PollSlowQoS(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if qos.APN != "" || qos.QCI != nil || qos.AMBRDownload != "" || qos.AMBRUpload != "" {
		t.Fatalf("expected non-matching enterprise AMBR not to attach under known active APN cmhk, got %+v", qos)
	}
}

func TestSwitchDataSIMViaSetFeatureConfig(t *testing.T) {
	var mu sync.Mutex
	var recorded []string
	activeSlot := 2
	slotMapCurrentSim := 2
	currentLocID := "bcpu_p0133_v2c7c"
	failNextSet := false
	failNextPrio := false
	failNextDiscovery := false
	failNextModemConfig := false
	holdNextSlot1Settle := false

	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
	}
	srvCfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer func() { _ = nc.Close() }()
				_, chans, reqs, err := ssh.NewServerConn(nc, srvCfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nch := range chans {
					ch, reqs2, _ := nch.Accept()
					go func() {
						defer func() { _ = ch.Close() }()
						for r := range reqs2 {
							if r.Type != "exec" {
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
								continue
							}
							var p struct{ Cmd string }
							_ = ssh.Unmarshal(r.Payload, &p)
							if r.WantReply {
								_ = r.Reply(true, nil)
							}
							mu.Lock()
							recorded = append(recorded, p.Cmd)
							curSlot := activeSlot
							loc := currentLocID
							var resp string
							switch {
							case strings.Contains(p.Cmd, "===MODEM_INFO==="):
								if failNextModemConfig {
									failNextModemConfig = false
									resp = synthetic3CCBatch + "\n===MODEM_CONFIG===\nCommand failed: Not found\n"
								} else {
									resp = synthetic3CCBatch + "\n===MODEM_CONFIG===\n{\"slot_feature\":{\"version\":2,\"s1_" + loc + "\":{\"network_mode\":\"NR5G\"},\"" + loc + "\":{\"failover\":{\"enable_switch\":false,\"current_sim\":" + strconv.Itoa(slotMapCurrentSim) + "}}}}\n"
								}
							case strings.Contains(p.Cmd, "get_all_config"):
								if failNextDiscovery {
									failNextDiscovery = false
									resp = `{"slot_feature":{"version":2}}`
								} else {
									resp = `{"slot_feature":{"version":2,"s1_` + loc + `":{"network_mode":"NR5G"},"s2_` + loc + `":{"network_mode":"NR5G"},"` + loc + `":{"failover":{"enable_switch":false,"esim2_enable":true,"current_sim":` + strconv.Itoa(slotMapCurrentSim) + `}}}}`
								}
							case strings.Contains(p.Cmd, "set_slot_priority_config"):
								if failNextPrio {
									failNextPrio = false
									resp = `{"ok":false,"error":"priority rejected"}`
								} else {
									resp = `{"ok":true}`
								}
							case strings.Contains(p.Cmd, "set_feature_config"):
								if failNextSet {
									failNextSet = false
									resp = `{"ok":false,"error":"lock failed"}`
								} else {
									target := 0
									if strings.Contains(p.Cmd, `"current_sim":1`) {
										target = 1
									} else if strings.Contains(p.Cmd, `"current_sim":2`) {
										target = 2
									}
									if target == slotMapCurrentSim {
										resp = `{"ok":true,"changed":false}`
									} else {
										slotMapCurrentSim = target
										if holdNextSlot1Settle && target == 1 {
											holdNextSlot1Settle = false
											// Simulate asynchronous bearer switch still settling while slot_map already updated
										} else {
											activeSlot = target
										}
										resp = `{"ok":true,"changed":true}`
									}
								}
							case strings.Contains(p.Cmd, "===MS==="):
								resp = "===MS===\n{\"modems\":[{\"current_sim_slot\":" + strconv.Itoa(curSlot) + "}]}\n===CM===\n{\"cms\":[{\"slot\":" + strconv.Itoa(curSlot) + ",\"status\":7}]}\n"
							case strings.Contains(p.Cmd, `cellular.modem status`):
								resp = `{"modems":[{"current_sim_slot":` + strconv.Itoa(curSlot) + `}]}`
							}
							mu.Unlock()
							if resp != "" {
								_, _ = ch.Write([]byte(resp))
							}
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
							return
						}
					}()
				}
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "set-feature-switch")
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
	conn, _ := router.NewConnector(sqlDB, credSvc, broker, red, logger, router.ConnectorConfig{
		KeepaliveInterval:    time.Second,
		KeepaliveTimeout:     time.Second,
		StandbyProbeInterval: time.Second,
		DialTimeout:          time.Second,
		SwitchGraceWindow:    2 * time.Second,
		SwitchPollInterval:   25 * time.Millisecond,
		FailbackThreshold:    2,
	})
	_, _ = conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: c1.ID, Enabled: true}})
	sched := router.NewScheduler(conn, broker, router.SchedulerConfig{})
	col := NewCollector(conn, sched, broker, red)

	// 1. Cold switch tolerates non-object siblings in slot_feature and sends minimal current_sim-only patch
	out1, err := col.SwitchDataSIMAndWait(context.Background(), SwitchSIMRequest{TargetSlot: 1, Confirmed: true})
	if err != nil || !out1.OK {
		t.Fatalf("expected cold set_feature_config switch to succeed, got out=%+v err=%v", out1, err)
	}
	mu.Lock()
	cmds1 := strings.Join(recorded, "\n")
	recorded = nil
	failNextModemConfig = true
	mu.Unlock()
	wantCmd1 := `ubus call cellular.modem set_feature_config '{"location_id":"bcpu_p0133_v2c7c","bus":"cpu","data":{"failover":{"current_sim":1}}}'`
	if !strings.Contains(cmds1, wantCmd1) {
		t.Fatalf("expected minimal set_feature_config payload %s, got:\n%s", wantCmd1, cmds1)
	}
	for _, forbidden := range []string{"enable_switch", "esim2_enable", "slot_type", "MANUAL_SWITCH"} {
		if strings.Contains(cmds1, forbidden) {
			t.Fatalf("unexpected field/command %q in switch commands:\n%s", forbidden, cmds1)
		}
	}

	// 2. Optional MODEM_CONFIG failure in PollFast does not abort telemetry and guards exit status with || true
	snapDegraded, err := col.PollFast(context.Background())
	if err != nil || !snapDegraded.Available {
		t.Fatalf("expected PollFast to stay available when MODEM_CONFIG fails, got snap=%+v err=%v", snapDegraded, err)
	}
	mu.Lock()
	fastCmds := strings.Join(recorded, "\n")
	recorded = nil
	failNextSet = true
	currentLocID = "bcpu_p9999_v2c7c"
	mu.Unlock()
	if !strings.Contains(fastCmds, `get_all_config '{"bus":"cpu"}' || true`) {
		t.Fatalf("expected optional MODEM_CONFIG probe in fast batch to guard exit code with || true, got:\n%s", fastCmds)
	}

	// 3. RPC error fails fast and causes the next switch to re-discover a rotated location_id
	if _, err := col.SwitchDataSIMAndWait(context.Background(), SwitchSIMRequest{TargetSlot: 2, Confirmed: true}); err == nil || !strings.Contains(err.Error(), "lock failed") {
		t.Fatalf("expected fast error on set_feature_config JSON error, got err=%v", err)
	}
	mu.Lock()
	recorded = nil
	mu.Unlock()
	outRotated, err := col.SwitchDataSIMAndWait(context.Background(), SwitchSIMRequest{TargetSlot: 2, Confirmed: true})
	if err != nil || !outRotated.OK {
		t.Fatalf("expected re-discovered rotated location_id switch to succeed, got out=%+v err=%v", outRotated, err)
	}
	mu.Lock()
	cmdsRotated := strings.Join(recorded, "\n")
	recorded = nil
	// Hold bearer transition while slot_map updates to 1, then send a repeated request for slot 1
	holdNextSlot1Settle = true
	mu.Unlock()
	if !strings.Contains(cmdsRotated, `"location_id":"bcpu_p9999_v2c7c"`) {
		t.Fatalf("expected rotated location_id to be discovered after RPC error, got:\n%s", cmdsRotated)
	}

	// 4. Repeated request for the same target while first switch is still settling must stay idempotent
	// and never issue a reverse write to the old slot.
	if err := col.SwitchDataSIM(context.Background(), SwitchSIMRequest{TargetSlot: 1, Confirmed: true}); err != nil {
		t.Fatalf("first in-flight switch to slot 1 failed: %v", err)
	}
	if err := col.SwitchDataSIM(context.Background(), SwitchSIMRequest{TargetSlot: 1, Confirmed: true}); err != nil {
		t.Fatalf("repeated in-flight switch to slot 1 failed: %v", err)
	}
	mu.Lock()
	cmdsRepeat := strings.Join(recorded, "\n")
	recorded = nil
	activeSlot = 1
	failNextPrio = true
	mu.Unlock()
	if strings.Contains(cmdsRepeat, `"current_sim":2`) {
		t.Fatalf("expected repeated target-1 switch never to write opposite slot 2, got:\n%s", cmdsRepeat)
	}

	// 5. set_slot_priority_config exit-0 JSON error fails fast without calling set_feature_config
	if _, err := col.SwitchDataSIMAndWait(context.Background(), SwitchSIMRequest{TargetSlot: 2, PinPriority: true, Confirmed: true}); err == nil || !strings.Contains(err.Error(), "priority rejected") {
		t.Fatalf("expected set_slot_priority_config JSON error to fail fast, got err=%v", err)
	}
	mu.Lock()
	cmdsPrioErr := strings.Join(recorded, "\n")
	recorded = nil
	mu.Unlock()
	if strings.Contains(cmdsPrioErr, "set_feature_config") {
		t.Fatalf("expected failed set_slot_priority_config not to dispatch set_feature_config, got:\n%s", cmdsPrioErr)
	}

	// 6. Cold discovery failure with PinPriority=true must NOT mutate slot_priority first
	colCold := NewCollector(conn, sched, broker, red)
	mu.Lock()
	failNextDiscovery = true
	recorded = nil
	mu.Unlock()
	if _, err := colCold.SwitchDataSIMAndWait(context.Background(), SwitchSIMRequest{TargetSlot: 2, PinPriority: true, Confirmed: true}); err == nil {
		t.Fatal("expected cold discovery failure to return an error")
	}
	mu.Lock()
	cmdsColdFail := strings.Join(recorded, "\n")
	mu.Unlock()
	if strings.Contains(cmdsColdFail, "set_slot_priority_config") {
		t.Fatalf("expected discovery failure to abort before mutating slot_priority, got:\n%s", cmdsColdFail)
	}
}

func TestLocationIDValidationAndRPCErrorExtraction(t *testing.T) {
	// Non-object siblings are skipped and unsafe keys are rejected
	raw := `{"slot_feature":{"version":2,"bcpu_bad'id":{"failover":{"current_sim":1}},"bcpu_p0133_v2c7c":{"failover":{"current_sim":1}}}}`
	if got := findFailoverLocationID(raw); got != "bcpu_p0133_v2c7c" {
		t.Fatalf("expected bcpu_p0133_v2c7c, got %q", got)
	}
	unsafeOnly := `{"slot_feature":{"bcpu_bad'id;reboot":{"failover":{"current_sim":1}}}}`
	if got := findFailoverLocationID(unsafeOnly); got != "" {
		t.Fatalf("expected unsafe location_id to be rejected, got %q", got)
	}
	for _, bad := range []string{"", "bcpu_a'b", "bcpu_a;id", "bcpu a"} {
		if _, err := buildSetCurrentSimCmd(bad, 1); err == nil {
			t.Fatalf("expected buildSetCurrentSimCmd(%q) to fail", bad)
		}
	}
	cmd, err := buildSetCurrentSimCmd("bcpu_p0133_v2c7c", 2)
	if err != nil || cmd != `ubus call cellular.modem set_feature_config '{"location_id":"bcpu_p0133_v2c7c","bus":"cpu","data":{"failover":{"current_sim":2}}}'` {
		t.Fatalf("unexpected buildSetCurrentSimCmd result: cmd=%q err=%v", cmd, err)
	}

	rpcCases := []struct {
		raw     string
		wantErr string
	}{
		{raw: `{"ok":true,"changed":true}`, wantErr: ""},
		{raw: `{"ok":true,"changed":false}`, wantErr: ""},
		{raw: `{"ok":false}`, wantErr: "command returned ok=false"},
		{raw: `{"ok":false,"error":"lock failed"}`, wantErr: "lock failed"},
		{raw: `{"error":"failed to push event"}`, wantErr: "failed to push event"},
		{raw: `{"error":{"code":-1,"message":"denied"}}`, wantErr: "denied (code -1)"},
	}
	for _, tc := range rpcCases {
		if got := extractRPCError([]byte(tc.raw)); got != tc.wantErr {
			t.Fatalf("extractRPCError(%s) = %q, want %q", tc.raw, got, tc.wantErr)
		}
	}
}

func TestSwitchLifecycleListenerEventsAndGuards(t *testing.T) {
	var mu sync.Mutex
	activeSlot := 1
	bearerHasIP := true
	slotType2 := 0
	failNextModemPoll := false

	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
	}
	srvCfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer func() { _ = nc.Close() }()
				_, chans, reqs, err := ssh.NewServerConn(nc, srvCfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nch := range chans {
					ch, reqs2, _ := nch.Accept()
					go func() {
						defer func() { _ = ch.Close() }()
						for r := range reqs2 {
							if r.Type != "exec" {
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
								continue
							}
							var p struct{ Cmd string }
							_ = ssh.Unmarshal(r.Payload, &p)
							if r.WantReply {
								_ = r.Reply(true, nil)
							}
							mu.Lock()
							if strings.Contains(p.Cmd, "set_feature_config") && strings.Contains(p.Cmd, `"current_sim":2`) {
								activeSlot = 2
							}
							if strings.Contains(p.Cmd, "set_feature_config") && strings.Contains(p.Cmd, `"current_sim":1`) {
								activeSlot = 1
							}
							if strings.Contains(p.Cmd, "set_slot_type") && strings.Contains(p.Cmd, `"type":1`) {
								slotType2 = 1
							}
							if strings.Contains(p.Cmd, "set_slot_type") && strings.Contains(p.Cmd, `"type":0`) {
								slotType2 = 0
								failNextModemPoll = true
							}
							cur := activeSlot
							hasIP := bearerHasIP
							st2 := slotType2
							failPoll := false
							if failNextModemPoll && strings.Contains(p.Cmd, "===MODEM_INFO===") {
								failPoll = true
								failNextModemPoll = false
							}
							mu.Unlock()

							if failPoll {
								_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 1}))
								return
							}

							var resp string
							switch {
							case strings.Contains(p.Cmd, "===MS==="):
								resp = "===MS===\n{\"modems\":[{\"current_sim_slot\":" + strconv.Itoa(cur) + "}]}\n===CM===\n{\"cms\":[{\"slot\":" + strconv.Itoa(cur) + ",\"status\":7}]}\n"
							case strings.Contains(p.Cmd, "===MODEM_INFO==="):
								iface := `{"up":false,"l3_device":"","ipv4-address":[],"ipv6-address":[]}`
								if hasIP {
									iface = `{"up":true,"l3_device":"rmnet_data0","ipv4-address":[{"address":"10.0.0.2","mask":29}],"ipv6-address":[]}`
								}
								resp = "===MODEM_INFO===\n{\"modems\":[{\"name\":\"RG650V\"}]}\n" +
									"===MODEM_STATUS===\n{\"modems\":[{\"slot_switch_enable\":false,\"current_sim_slot\":" + strconv.Itoa(cur) + "}]}\n" +
									"===SIM_STATUS===\n{\"sims\":[{\"slot\":1,\"iccid\":\"89010000000000000001\",\"status\":7},{\"slot\":2,\"iccid\":\"89010000000000000002\",\"status\":7}]}\n" +
									"===SIM_INFO===\n{\"sims\":[{\"slot\":1,\"phone_number\":\"\"},{\"slot\":2,\"phone_number\":\"\"}]}\n" +
									"===IFACE_MODEM===\n" + iface + "\n" +
									"===FAILOVER===\n{\"result\":{\"enable_switch\":false,\"current_sim\":" + strconv.Itoa(cur) + ",\"slot_type\":[{\"slot\":1,\"type\":0},{\"slot\":2,\"type\":" + strconv.Itoa(st2) + "}]}}\n"
							case strings.Contains(p.Cmd, "===PROFILE_INFO==="):
								resp = "===PROFILE_INFO===\n{\"result\":{\"eid\":\"8904\",\"profile_list\":[]}}\n===LPA_INFO2===\n"
							case strings.Contains(p.Cmd, "===FAILOVER==="):
								resp = "===FAILOVER===\n{\"result\":{\"slot_type\":[{\"slot\":1,\"type\":0},{\"slot\":2,\"type\":" + strconv.Itoa(st2) + "}]}}\n===CM2===\n{\"cms\":[{\"slot\":2,\"status\":8}]}\n"
							case strings.Contains(p.Cmd, "get_all_config"):
								resp = `{"slot_feature":{"bcpu_p0133_v2c7c":{"failover":{"enable_switch":false,"current_sim":1}}}}`
							case strings.Contains(p.Cmd, "set_feature_config"):
								resp = `{"ok":true,"changed":true}`
							}
							if resp != "" {
								_, _ = ch.Write([]byte(resp))
							}
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
							return
						}
					}()
				}
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "lifecycle-test")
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
	conn, _ := router.NewConnector(sqlDB, credSvc, broker, red, logger, router.ConnectorConfig{
		KeepaliveInterval:    time.Second,
		KeepaliveTimeout:     time.Second,
		StandbyProbeInterval: time.Second,
		DialTimeout:          time.Second,
		SwitchGraceWindow:    2 * time.Second,
		SwitchPollInterval:   20 * time.Millisecond,
		FailbackThreshold:    2,
	})
	_, _ = conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: c1.ID, Enabled: true}})
	sched := router.NewScheduler(conn, broker, router.SchedulerConfig{})
	col := NewCollector(conn, sched, broker, red)

	var evMu sync.Mutex
	var gotEvents []SwitchLifecycleEvent
	col.AddSwitchLifecycleListener(func(ev SwitchLifecycleEvent) {
		evMu.Lock()
		gotEvents = append(gotEvents, ev)
		evMu.Unlock()
	})

	// Seed initial PollFast on slot 1 (must not emit slot_changed because lastSlot was 0)
	if _, err := col.PollFast(context.Background()); err != nil {
		t.Fatal(err)
	}
	evMu.Lock()
	if len(gotEvents) != 0 {
		evMu.Unlock()
		t.Fatalf("expected 0 lifecycle events on initial PollFast, got %+v", gotEvents)
	}
	evMu.Unlock()

	// 1. SwitchDataSIM to slot 2 without IP yet -> BearerReady=false, and NO duplicate external slot_changed!
	mu.Lock()
	bearerHasIP = false
	mu.Unlock()
	out, err := col.SwitchDataSIMAndWait(context.Background(), SwitchSIMRequest{TargetSlot: 2, Confirmed: true})
	if err != nil || !out.OK {
		t.Fatalf("SwitchDataSIMAndWait failed: out=%+v err=%v", out, err)
	}
	evMu.Lock()
	if len(gotEvents) != 2 ||
		gotEvents[0].Phase != "started" || gotEvents[0].Slot != 2 ||
		gotEvents[1].Phase != "completed" || !gotEvents[1].OK || gotEvents[1].Slot != 2 || gotEvents[1].BearerReady {
		evMu.Unlock()
		t.Fatalf("unexpected events after SwitchDataSIM without IP: %+v", gotEvents)
	}
	gotEvents = nil
	evMu.Unlock()

	// 2. Dormant Slot 2 SetSlotType while Slot 1 holds active data -> must report observed active slot 1 (never 2!)
	mu.Lock()
	activeSlot = 1
	bearerHasIP = true
	mu.Unlock()
	if _, err := col.PollFast(context.Background()); err != nil {
		t.Fatal(err)
	}
	evMu.Lock()
	gotEvents = nil
	evMu.Unlock()

	if err := col.SetSlotType(context.Background(), SlotTypeRequest{Slot: 2, Type: 1, Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		evMu.Lock()
		n := len(gotEvents)
		evMu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	evMu.Lock()
	if len(gotEvents) != 2 ||
		gotEvents[0].Phase != "started" || gotEvents[0].Kind != router.SwitchKindSlotType ||
		gotEvents[1].Phase != "completed" || gotEvents[1].Slot != 1 || !gotEvents[1].BearerReady {
		evMu.Unlock()
		t.Fatalf("expected SetSlotType completed with observed Slot=1 & BearerReady=true, got %+v", gotEvents)
	}
	gotEvents = nil
	evMu.Unlock()

	// 3. External slot change detected by PollFast -> emits slot_changed
	mu.Lock()
	activeSlot = 2
	bearerHasIP = true
	mu.Unlock()
	if _, err := col.PollFast(context.Background()); err != nil {
		t.Fatal(err)
	}
	evMu.Lock()
	if len(gotEvents) != 1 ||
		gotEvents[0].Phase != "slot_changed" || gotEvents[0].Kind != "external" ||
		gotEvents[0].PrevSlot != 1 || gotEvents[0].Slot != 2 || !gotEvents[0].BearerReady {
		evMu.Unlock()
		t.Fatalf("expected external slot_changed 1->2 with BearerReady=true, got %+v", gotEvents)
	}
	evMu.Unlock()

	// 4. Delayed bearer IP on same slot emits bearer_ready once (not duplicated on subsequent PollFast)
	mu.Lock()
	activeSlot = 2
	bearerHasIP = false
	mu.Unlock()
	if _, err := col.PollFast(context.Background()); err != nil {
		t.Fatal(err)
	}
	evMu.Lock()
	gotEvents = nil
	evMu.Unlock()

	mu.Lock()
	bearerHasIP = true
	mu.Unlock()
	if _, err := col.PollFast(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := col.PollFast(context.Background()); err != nil {
		t.Fatal(err)
	}
	evMu.Lock()
	if len(gotEvents) != 1 ||
		gotEvents[0].Phase != "bearer_ready" || gotEvents[0].Kind != "poll_fast" ||
		gotEvents[0].Slot != 2 || !gotEvents[0].BearerReady {
		evMu.Unlock()
		t.Fatalf("expected single bearer_ready event on slot 2 IP arrival, got %+v", gotEvents)
	}
	gotEvents = nil
	evMu.Unlock()

	// 5. IsSwitchInFlight remains true during "completed" listener invocation while IsSwitchReconnecting clears before "completed"
	var inFlightAtStarted, inFlightAtCompleted bool
	var reconnectingAtStarted, reconnectingAtCompleted bool
	var probeDone atomic.Bool
	col.AddSwitchLifecycleListener(func(ev SwitchLifecycleEvent) {
		if probeDone.Load() {
			return
		}
		switch ev.Phase {
		case "started":
			inFlightAtStarted = col.IsSwitchInFlight()
			reconnectingAtStarted = col.IsSwitchReconnecting()
		case "completed":
			inFlightAtCompleted = col.IsSwitchInFlight()
			reconnectingAtCompleted = col.IsSwitchReconnecting()
			probeDone.Store(true)
		}
	})
	if col.IsSwitchInFlight() || col.IsSwitchReconnecting() {
		t.Fatalf("expected IsSwitchInFlight()/IsSwitchReconnecting()=false before switch")
	}
	if out, err := col.SwitchDataSIMAndWait(context.Background(), SwitchSIMRequest{TargetSlot: 1, Confirmed: true}); err != nil || !out.OK {
		t.Fatalf("SwitchDataSIMAndWait 1 failed: out=%+v err=%v", out, err)
	}
	if !inFlightAtStarted || !inFlightAtCompleted || col.IsSwitchInFlight() {
		t.Fatalf("unexpected IsSwitchInFlight timeline: started=%v completed=%v after=%v", inFlightAtStarted, inFlightAtCompleted, col.IsSwitchInFlight())
	}
	if !reconnectingAtStarted || reconnectingAtCompleted || col.IsSwitchReconnecting() {
		t.Fatalf("unexpected IsSwitchReconnecting timeline: started=%v completed=%v after=%v", reconnectingAtStarted, reconnectingAtCompleted, col.IsSwitchReconnecting())
	}

	// 6. Post-switch PollFast failure on SetSlotType reports unconfirmed Slot=0, BearerReady=false
	evMu.Lock()
	gotEvents = nil
	evMu.Unlock()
	mu.Lock()
	bearerHasIP = false
	mu.Unlock()
	if err := col.SetSlotType(context.Background(), SlotTypeRequest{Slot: 2, Type: 0, Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		evMu.Lock()
		n := len(gotEvents)
		evMu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	evMu.Lock()
	if len(gotEvents) != 2 || gotEvents[1].Phase != "completed" || gotEvents[1].Slot != 0 || gotEvents[1].BearerReady {
		evMu.Unlock()
		t.Fatalf("expected Slot=0 BearerReady=false when post-SetSlotType PollFast fails, got %+v", gotEvents)
	}
	evMu.Unlock()

	// 7. Concurrent PollFast observing bearer IP while "completed" listener is still in flight must emit catch-up bearer_ready
	evMu.Lock()
	gotEvents = nil
	evMu.Unlock()
	mu.Lock()
	activeSlot = 2
	bearerHasIP = false
	mu.Unlock()
	var catchupTriggered atomic.Bool
	col.AddSwitchLifecycleListener(func(ev SwitchLifecycleEvent) {
		if ev.Phase != "completed" || !catchupTriggered.CompareAndSwap(false, true) {
			return
		}
		mu.Lock()
		bearerHasIP = true
		mu.Unlock()
		if _, err := col.PollFast(context.Background()); err != nil {
			t.Errorf("concurrent PollFast in completed listener failed: %v", err)
		}
	})
	if out, err := col.SwitchDataSIMAndWait(context.Background(), SwitchSIMRequest{TargetSlot: 2, Confirmed: true}); err != nil || !out.OK {
		t.Fatalf("SwitchDataSIMAndWait 2 failed: out=%+v err=%v", out, err)
	}
	evMu.Lock()
	if len(gotEvents) != 3 ||
		gotEvents[0].Phase != "started" ||
		gotEvents[1].Phase != "completed" || gotEvents[1].BearerReady ||
		gotEvents[2].Phase != "bearer_ready" || gotEvents[2].Slot != 2 || !gotEvents[2].BearerReady {
		evMu.Unlock()
		t.Fatalf("expected started + completed(false) + catch-up bearer_ready(slot 2), got %+v", gotEvents)
	}
	evMu.Unlock()
}

// TestDelayedPreSwitchPollDoesNotMarkNewBearerReady verifies that a PollFast whose SSH read
// captured an active bearer IP BEFORE SetSlotType(eSIM) began (astra-R3-B1) cannot overwrite
// post-switch telemetry or emit a false bearer_ready event upon returning during/after switch completion.
func TestDelayedPreSwitchPollDoesNotMarkNewBearerReady(t *testing.T) {
	var mu sync.Mutex
	activeSlot := 2
	bearerHasIP := true
	slotType2 := 0
	var holdNext atomic.Bool
	var failHeldNext atomic.Bool
	var hookMu sync.Mutex
	sampled := make(chan struct{})
	release := make(chan struct{})
	sampledRef := sampled
	releaseRef := release

	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
	}
	srvCfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer func() { _ = nc.Close() }()
				_, chans, reqs, err := ssh.NewServerConn(nc, srvCfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nch := range chans {
					ch, reqs2, _ := nch.Accept()
					go func() {
						defer func() { _ = ch.Close() }()
						for r := range reqs2 {
							if r.Type != "exec" {
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
								continue
							}
							var p struct{ Cmd string }
							_ = ssh.Unmarshal(r.Payload, &p)
							if r.WantReply {
								_ = r.Reply(true, nil)
							}
							mu.Lock()
							if strings.Contains(p.Cmd, "set_slot_type") && strings.Contains(p.Cmd, `"type":1`) {
								slotType2 = 1
								bearerHasIP = false
							}
							cur := activeSlot
							hasIP := bearerHasIP
							st2 := slotType2
							mu.Unlock()

							if strings.Contains(p.Cmd, "===MODEM_INFO===") && holdNext.CompareAndSwap(true, false) {
								hookMu.Lock()
								sCh, rCh := sampledRef, releaseRef
								hookMu.Unlock()
								close(sCh)
								<-rCh
								if failHeldNext.CompareAndSwap(true, false) {
									_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 1}))
									return
								}
							}

							var resp string
							switch {
							case strings.Contains(p.Cmd, "===MODEM_INFO==="):
								iface := `{"up":false,"l3_device":"","ipv4-address":[],"ipv6-address":[]}`
								if hasIP {
									iface = `{"up":true,"l3_device":"rmnet_data0","ipv4-address":[{"address":"10.0.0.2","mask":29}],"ipv6-address":[]}`
								}
								resp = "===MODEM_INFO===\n{\"modems\":[{\"name\":\"RG650V\"}]}\n" +
									"===MODEM_STATUS===\n{\"modems\":[{\"slot_switch_enable\":false,\"current_sim_slot\":" + strconv.Itoa(cur) + "}]}\n" +
									"===SIM_STATUS===\n{\"sims\":[{\"slot\":1,\"iccid\":\"89010000000000000001\",\"status\":7},{\"slot\":2,\"iccid\":\"89010000000000000002\",\"status\":7}]}\n" +
									"===SIM_INFO===\n{\"sims\":[{\"slot\":1,\"phone_number\":\"\"},{\"slot\":2,\"phone_number\":\"\"}]}\n" +
									"===IFACE_MODEM===\n" + iface + "\n" +
									"===FAILOVER===\n{\"result\":{\"enable_switch\":false,\"current_sim\":" + strconv.Itoa(cur) + ",\"slot_type\":[{\"slot\":1,\"type\":0},{\"slot\":2,\"type\":" + strconv.Itoa(st2) + "}]}}\n"
							case strings.Contains(p.Cmd, "===PROFILE_INFO==="):
								resp = "===PROFILE_INFO===\n{\"result\":{\"eid\":\"8904\",\"profile_list\":[]}}\n===LPA_INFO2===\n"
							case strings.Contains(p.Cmd, "===FAILOVER==="):
								resp = "===FAILOVER===\n{\"result\":{\"slot_type\":[{\"slot\":1,\"type\":0},{\"slot\":2,\"type\":" + strconv.Itoa(st2) + "}]}}\n===CM2===\n{\"cms\":[{\"slot\":2,\"status\":7}]}\n"
							case strings.Contains(p.Cmd, "get_all_config"):
								resp = `{"slot_feature":{"bcpu_p0133_v2c7c":{"failover":{"enable_switch":false,"current_sim":2}}}}`
							}
							if resp != "" {
								_, _ = ch.Write([]byte(resp))
							}
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
							return
						}
					}()
				}
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "stale-poll-test")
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
	conn, _ := router.NewConnector(sqlDB, credSvc, broker, red, logger, router.ConnectorConfig{
		KeepaliveInterval:    time.Second,
		KeepaliveTimeout:     time.Second,
		StandbyProbeInterval: time.Second,
		DialTimeout:          time.Second,
		SwitchGraceWindow:    2 * time.Second,
		SwitchPollInterval:   20 * time.Millisecond,
		FailbackThreshold:    2,
	})
	_, _ = conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: c1.ID, Enabled: true}})
	sched := router.NewScheduler(conn, broker, router.SchedulerConfig{})
	col := NewCollector(conn, sched, broker, red)

	if _, err := col.PollFast(context.Background()); err != nil {
		t.Fatal(err)
	}

	holdNext.Store(true)
	oldDone := make(chan error, 1)
	go func() {
		snap, err := col.EnsureFresh(context.Background(), time.Nanosecond)
		if err == nil && isBearerReady(snap) {
			t.Error("EnsureFresh returned the previous SIM's ready IP after switch invalidation")
		}
		oldDone <- err
	}()
	select {
	case <-sampled:
	case <-time.After(3 * time.Second):
		t.Fatal("fixture did not capture pre-switch ready bearer")
	}

	completedCh := make(chan struct{})
	falseReadyCh := make(chan struct{}, 1)
	col.AddSwitchLifecycleListener(func(ev SwitchLifecycleEvent) {
		switch ev.Phase {
		case "completed":
			if ev.BearerReady {
				falseReadyCh <- struct{}{}
			}
			close(release)
			<-oldDone
			close(completedCh)
		case "bearer_ready":
			falseReadyCh <- struct{}{}
		}
	})

	if err := col.SetSlotType(context.Background(), SlotTypeRequest{Slot: 2, Type: 1, Confirmed: true}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-completedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("SetSlotType switch did not complete")
	}
	select {
	case <-falseReadyCh:
		t.Fatal("delayed pre-switch PollFast falsely marked new down bearer ready")
	case <-time.After(100 * time.Millisecond):
	}
	snap, ok := col.LiveSnapshot(time.Minute)
	if !ok || snap.Network == nil || snap.Network.Up || len(snap.Network.IPv4) != 0 {
		t.Fatalf("expected post-switch down snapshot to remain intact, got ok=%v net=%+v", ok, snap.Network)
	}

	// Verify a delayed failed PollFast started before Invalidate() does not mark lastPollFailed on the fresh cache (astra-R4-N1).
	sampled2 := make(chan struct{})
	release2 := make(chan struct{})
	hookMu.Lock()
	sampledRef = sampled2
	releaseRef = release2
	hookMu.Unlock()
	failHeldNext.Store(true)
	holdNext.Store(true)
	staleErrDone := make(chan error, 1)
	go func() {
		_, err := col.PollFast(context.Background())
		staleErrDone <- err
	}()
	select {
	case <-sampled2:
	case <-time.After(3 * time.Second):
		t.Fatal("fixture did not capture second PollFast")
	}
	col.Invalidate()
	if _, err := col.PollFast(context.Background()); err != nil {
		t.Fatalf("fresh post-invalidation PollFast failed: %v", err)
	}
	close(release2)
	if err := <-staleErrDone; err == nil {
		t.Fatalf("expected held SSH error poll to fail")
	}
	if _, ok := col.LiveSnapshot(time.Minute); !ok {
		t.Fatalf("delayed stale PollFast error poisoned fresh cache via lastPollFailed")
	}
}

func TestReconnectDataAndWaitAndHandler(t *testing.T) {
	var mu sync.Mutex
	activeSlot := 2
	cmStatus := 7
	rtPhase := 7
	rtEpoch := int64(39)
	rtDialStart := int64(1000)
	ifaceUp := true
	ifaceUptime := int64(1800)
	verifyPolls := 0
	var dispatchedCmds []string
	var qosPolls atomic.Int32

	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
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
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, chans, reqs, err := ssh.NewServerConn(conn, srvCfg)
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
							var resp string
							mu.Lock()
							switch {
							case strings.Contains(payload.Cmd, "sh -c") && strings.Contains(payload.Cmd, `"func\":\"disconnect\"`):
								dispatchedCmds = append(dispatchedCmds, payload.Cmd)
								verifyPolls = 0
								resp = ""
							case strings.Contains(payload.Cmd, "===RT1==="):
								resp = fmt.Sprintf(
									"===MS===\n{\"modems\":[{\"bus\":\"cpu\",\"current_sim_slot\":%d}]}\n"+
										"===IF===\n{\"up\":%t,\"uptime\":%d,\"ipv4-address\":[{\"address\":\"10.0.0.10\",\"mask\":29}]}\n"+
										"===RT1===\n{\"exists\":true,\"phase\":0,\"active_req_type\":0,\"epoch\":10,\"dial_start_sec\":0}\n"+
										"===RT2===\n{\"exists\":true,\"phase\":%d,\"active_req_type\":0,\"epoch\":%d,\"dial_start_sec\":%d}\n",
									activeSlot, ifaceUp, ifaceUptime, rtPhase, rtEpoch, rtDialStart,
								)
							case strings.Contains(payload.Cmd, "===RT==="):
								verifyPolls++
								// Poll 1 still sees the OLD session (epoch 39, uptime 1800) -> verifyFn MUST NOT complete prematurely.
								// Poll 2 sees mid-teardown (phase 0, up false, epoch 40).
								// Poll 3 sees brand-new connected session (phase 7, epoch 41, dial_start_sec 1025, uptime 2).
								if verifyPolls == 2 {
									cmStatus = 8
									rtPhase = 0
									rtEpoch = 40
									ifaceUp = false
									ifaceUptime = 0
								} else if verifyPolls >= 3 {
									cmStatus = 7
									rtPhase = 7
									rtEpoch = 41
									rtDialStart = 1025
									ifaceUp = true
									ifaceUptime = 2
								}
								ipv4JSON := `[]`
								if ifaceUp {
									ipv4JSON = `[{"address":"10.0.0.22","mask":29}]`
								}
								resp = fmt.Sprintf(
									"===MS===\n{\"modems\":[{\"bus\":\"cpu\",\"current_sim_slot\":%d}]}\n"+
										"===CM===\n{\"cms\":[{\"slot\":%d,\"status\":%d}]}\n"+
										"===RT===\n{\"exists\":true,\"phase\":%d,\"active_req_type\":0,\"epoch\":%d,\"dial_start_sec\":%d}\n"+
										"===IF===\n{\"up\":%t,\"uptime\":%d,\"ipv4-address\":%s,\"ipv6-address\":[]}\n",
									activeSlot, activeSlot, cmStatus, rtPhase, rtEpoch, rtDialStart, ifaceUp, ifaceUptime, ipv4JSON,
								)
							case strings.Contains(payload.Cmd, "AT+QNWINFO"):
								qosPolls.Add(1)
								resp = "+QNWINFO: \"TDD NR5G\",\"46000\",\"NR5G BAND 41\",504990\nOK\n"
							case strings.Contains(payload.Cmd, "nr5g_qos"):
								resp = "+QNWCFG: \"nr5g_qos\",1,\"cmhk\",1,8\nOK\n"
							case strings.Contains(payload.Cmd, "nr5g_ambr"):
								resp = "+QNWCFG: \"nr5g_ambr\",\"cmhk\",6,4000,6,4000\nOK\n"
							case strings.Contains(payload.Cmd, "===MODEM_INFO==="):
								resp = synthetic3CCBatch
							}
							mu.Unlock()
							if resp != "" {
								_, _ = ch.Write([]byte(resp))
							}
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
							return
						}
					}()
				}
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "reconnect-test")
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
	conn, _ := router.NewConnector(sqlDB, credSvc, broker, red, logger, router.ConnectorConfig{
		KeepaliveInterval:    time.Second,
		KeepaliveTimeout:     time.Second,
		StandbyProbeInterval: time.Second,
		DialTimeout:          time.Second,
		SwitchGraceWindow:    3 * time.Second,
		SwitchPollInterval:   20 * time.Millisecond,
		SwitchCompletedHold:  50 * time.Millisecond,
		FailbackThreshold:    2,
	})
	_, _ = conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: c1.ID, Enabled: true}})
	sched := router.NewScheduler(conn, broker, router.SchedulerConfig{})
	col := NewCollector(conn, sched, broker, red)

	// Seed snapshot + cached QoS on Slot 2
	if _, err := col.PollFast(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := col.PollSlowQoS(context.Background()); err != nil {
		t.Fatal(err)
	}
	qosBefore := qosPolls.Load()

	var evMu sync.Mutex
	var eventsSeen []SwitchLifecycleEvent
	col.AddSwitchLifecycleListener(func(ev SwitchLifecycleEvent) {
		evMu.Lock()
		eventsSeen = append(eventsSeen, ev)
		evMu.Unlock()
	})

	// 1. Pre-flight rejects requesting inactive Slot 1 with ErrSlotNotActive and dispatches nothing
	if _, err := col.ReconnectDataAndWait(context.Background(), ReconnectDataRequest{Slot: 1, Confirmed: true}); !errors.Is(err, ErrSlotNotActive) {
		t.Fatalf("expected ErrSlotNotActive for inactive Slot 1, got %v", err)
	}
	mu.Lock()
	if len(dispatchedCmds) != 0 {
		mu.Unlock()
		t.Fatalf("expected 0 dispatched reconnect commands on ErrSlotNotActive, got %d", len(dispatchedCmds))
	}
	mu.Unlock()

	// 2. Active Slot 2 reconnect skips false-positive poll 1, observes transition, completes on poll 3, and clears/refreshes QoS
	out, err := col.ReconnectDataAndWait(context.Background(), ReconnectDataRequest{Slot: 2, Confirmed: true})
	if err != nil || !out.OK {
		t.Fatalf("expected ReconnectDataAndWait success, got out=%+v err=%v", out, err)
	}
	mu.Lock()
	if len(dispatchedCmds) != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 dispatched reconnect command, got %d", len(dispatchedCmds))
	}
	if verifyPolls < 3 {
		mu.Unlock()
		t.Fatalf("expected >= 3 verify polls (rejecting stale pre-disconnect session on poll 1), got %d", verifyPolls)
	}
	mu.Unlock()

	evMu.Lock()
	if len(eventsSeen) != 2 ||
		eventsSeen[0].Phase != "started" || eventsSeen[0].Kind != router.SwitchKindReconnect || eventsSeen[0].Slot != 2 ||
		eventsSeen[1].Phase != "completed" || eventsSeen[1].Kind != router.SwitchKindReconnect || !eventsSeen[1].OK || !eventsSeen[1].BearerReady {
		evMu.Unlock()
		t.Fatalf("unexpected SwitchLifecycleEvents for reconnect_data: %+v", eventsSeen)
	}
	evMu.Unlock()

	// Confirm PollSlowQoS was triggered again due to QoS invalidation on same-slot reconnect
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && qosPolls.Load() <= qosBefore {
		time.Sleep(15 * time.Millisecond)
	}
	if qosPolls.Load() <= qosBefore {
		t.Fatalf("expected post-reconnect QoS refresh (before=%d after=%d)", qosBefore, qosPolls.Load())
	}

	// 3. HTTP POST /api/cellular/reconnect status codes: 400 unconfirmed, 409 wrong slot, 202 active slot
	h := NewHandler(col)
	mux := http.NewServeMux()
	h.Register(mux)

	recBad := httptest.NewRecorder()
	mux.ServeHTTP(recBad, httptest.NewRequest(http.MethodPost, "/api/cellular/reconnect", strings.NewReader(`{"slot":2,"confirmed":false}`)))
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when confirmed=false, got %d", recBad.Code)
	}

	recConflict := httptest.NewRecorder()
	mux.ServeHTTP(recConflict, httptest.NewRequest(http.MethodPost, "/api/cellular/reconnect", strings.NewReader(`{"slot":1,"confirmed":true}`)))
	if recConflict.Code != http.StatusConflict {
		t.Fatalf("expected 409 when slot != active slot, got %d body=%s", recConflict.Code, recConflict.Body.String())
	}

	recOK := httptest.NewRecorder()
	mux.ServeHTTP(recOK, httptest.NewRequest(http.MethodPost, "/api/cellular/reconnect", strings.NewReader(`{"confirmed":true}`)))
	if recOK.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for confirmed active-slot reconnect, got %d body=%s", recOK.Code, recOK.Body.String())
	}
	var accepted map[string]any
	if err := json.Unmarshal(recOK.Body.Bytes(), &accepted); err != nil || accepted["target_slot"] != float64(2) {
		t.Fatalf("unexpected 202 payload: %s", recOK.Body.String())
	}

	// Wait for async 202 reconnect to finish cleanly before test teardown.
	waitDone := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitDone) && col.IsSwitchReconnecting() {
		time.Sleep(15 * time.Millisecond)
	}
}

func TestBuildReconnectDataCmdShellExecution(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh unavailable")
	}

	extractInner := func(cmd string) string {
		t.Helper()
		const prefix = "sh -c '"
		const suffix = "' </dev/null >/dev/null 2>&1 &"
		if !strings.HasPrefix(cmd, prefix) || !strings.HasSuffix(cmd, suffix) {
			t.Fatalf("unexpected reconnect command wrapper: %s", cmd)
		}
		if strings.Contains(cmd, "nohup") {
			t.Fatalf("reconnect command must not depend on nohup: %s", cmd)
		}
		return strings.TrimSuffix(strings.TrimPrefix(cmd, prefix), suffix)
	}

	setupStubs := func(t *testing.T, mode string) (string, string) {
		t.Helper()
		tmp := t.TempDir()
		binDir := filepath.Join(tmp, "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		logFile := filepath.Join(tmp, "ubus.log")
		pollCountFile := filepath.Join(tmp, "polls")

		ubusStub := fmt.Sprintf(`#!/bin/sh
echo "$*" >> %q
case "$*" in
  *cm_get_dial_runtime_status*)
    n=0
    [ -f %q ] && n=$(cat %q)
    n=$((n + 1))
    echo "$n" > %q
    if [ %q = "normal" ] && [ "$n" -ge 2 ]; then
      echo '{"phase":0}'
    else
      echo '{"phase":7}'
    fi
    ;;
  *)
    echo '{}'
    ;;
esac
`, logFile, pollCountFile, pollCountFile, pollCountFile, mode)
		if err := os.WriteFile(filepath.Join(binDir, "ubus"), []byte(ubusStub), 0o755); err != nil {
			t.Fatal(err)
		}

		jfStub := `#!/bin/sh
in=$(cat)
case "$*" in
  *"@.phase"*)
    printf '%s' "$in" | sed -n 's/.*"phase":\([0-9]*\).*/\1/p'
    ;;
esac
`
		if err := os.WriteFile(filepath.Join(binDir, "jsonfilter"), []byte(jfStub), 0o755); err != nil {
			t.Fatal(err)
		}
		return binDir, logFile
	}

	t.Run("normal_disconnect_wait_set_connect", func(t *testing.T) {
		binDir, logFile := setupStubs(t, "normal")
		inner := strings.ReplaceAll(extractInner(buildReconnectDataCmd(2)), "sleep 1", "sleep 0.05")
		cmd := exec.Command("sh", "-c", inner)
		cmd.Env = append(os.Environ(), "PATH="+binDir+":"+os.Getenv("PATH"))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("script failed: %v out=%s", err, string(out))
		}
		raw, _ := os.ReadFile(logFile)
		logStr := string(raw)
		if strings.Count(logStr, `"func":"disconnect"`) != 1 || strings.Count(logStr, `"func":"set_connect"`) != 1 {
			t.Fatalf("expected 1 disconnect and 1 set_connect, got log:\n%s", logStr)
		}
	})

	t.Run("sigterm_mid_wait_runs_set_connect_once", func(t *testing.T) {
		binDir, logFile := setupStubs(t, "hold")
		inner := strings.ReplaceAll(extractInner(buildReconnectDataCmd(2)), "sleep 1", "sleep 0.1")
		cmd := exec.Command("sh", "-c", inner)
		cmd.Env = append(os.Environ(), "PATH="+binDir+":"+os.Getenv("PATH"))
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if b, err := os.ReadFile(logFile); err == nil && strings.Contains(string(b), "cm_get_dial_runtime_status") {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
		raw, _ := os.ReadFile(logFile)
		logStr := string(raw)
		if strings.Count(logStr, `"func":"set_connect"`) != 1 {
			t.Fatalf("expected exactly 1 set_connect on SIGTERM, got log:\n%s", logStr)
		}
	})
}

func TestReconnectDataVerifyRejectsSSHErrorMissingSectionsAndConcurrentConflict(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == "pw" {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("bad pass")
		},
	}
	srvCfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	var (
		mu              sync.Mutex
		verifyPolls     int
		disconnectCalls int
		switchCalls     int
		slotTypeCalls   int
		inDispatch      = make(chan struct{}, 1)
		releaseDispatch = make(chan struct{})
		holdPoll6       = make(chan struct{})
		poll1Hit        = make(chan struct{}, 1)
		poll6Hit        = make(chan struct{}, 1)
	)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer func() { _ = nc.Close() }()
				_, chans, reqs, err := ssh.NewServerConn(nc, srvCfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for ncCh := range chans {
					if ncCh.ChannelType() != "session" {
						_ = ncCh.Reject(ssh.UnknownChannelType, "nope")
						continue
					}
					ch, reqs2, err := ncCh.Accept()
					if err != nil {
						continue
					}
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
							var (
								resp   string
								status uint32
							)
							mu.Lock()
							switch {
							case strings.Contains(payload.Cmd, "sh -c") && strings.Contains(payload.Cmd, `"func\":\"disconnect\"`):
								disconnectCalls++
								callNum := disconnectCalls
								mu.Unlock()
								if callNum == 1 {
									select {
									case inDispatch <- struct{}{}:
									default:
									}
									<-releaseDispatch
								}
								_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
								return
							case strings.Contains(payload.Cmd, "set_feature_config"):
								switchCalls++
							case strings.Contains(payload.Cmd, "set_slot_type"):
								slotTypeCalls++
							case strings.Contains(payload.Cmd, "===RT1==="):
								resp = "===MS===\n{\"modems\":[{\"bus\":\"cpu\",\"current_sim_slot\":2}]}\n" +
									"===IF===\n{\"up\":true,\"uptime\":1800,\"ipv4-address\":[{\"address\":\"10.0.0.10\",\"mask\":29}]}\n" +
									"===RT1===\n{\"exists\":true,\"phase\":0,\"active_req_type\":0,\"epoch\":10,\"dial_start_sec\":0}\n" +
									"===RT2===\n{\"exists\":true,\"phase\":7,\"active_req_type\":0,\"epoch\":39,\"dial_start_sec\":1000}\n"
							case strings.Contains(payload.Cmd, "===RT==="):
								verifyPolls++
								poll := verifyPolls
								mu.Unlock()
								switch poll {
								case 1:
									select {
									case poll1Hit <- struct{}{}:
									default:
									}
									// Poll 1: SSH command error -> MUST NOT latch sawTransition = true!
									status = 255
								case 2:
									// Poll 2: missing CM and IF sections -> MUST NOT latch sawTransition = true!
									resp = "===MS===\n{\"modems\":[{\"bus\":\"cpu\",\"current_sim_slot\":2}]}\n"
								case 3:
									// Poll 3: partial JSON omitting epoch/dial_start_sec and empty IF {} -> MUST NOT latch sawTransition or confirm!
									resp = "===MS===\n{\"modems\":[{\"bus\":\"cpu\",\"current_sim_slot\":2}]}\n" +
										"===CM===\n{\"cms\":[{\"slot\":2,\"status\":7}]}\n" +
										"===RT===\n{\"exists\":true,\"phase\":7,\"active_req_type\":0}\n" +
										"===IF===\n{}\n"
								case 4:
									// Poll 4: unchanged pre-disconnect session (epoch 39, dial_start_sec 1000, uptime 1805) -> MUST NOT complete!
									resp = "===MS===\n{\"modems\":[{\"bus\":\"cpu\",\"current_sim_slot\":2}]}\n" +
										"===CM===\n{\"cms\":[{\"slot\":2,\"status\":7}]}\n" +
										"===RT===\n{\"exists\":true,\"phase\":7,\"active_req_type\":0,\"epoch\":39,\"dial_start_sec\":1000}\n" +
										"===IF===\n{\"up\":true,\"uptime\":1805,\"ipv4-address\":[{\"address\":\"10.0.0.10\",\"mask\":29}],\"ipv6-address\":[]}\n"
								case 5:
									// Poll 5: new session (sawTransition=true) but ipv4-address contains only an empty {} object -> MUST NOT complete!
									resp = "===MS===\n{\"modems\":[{\"bus\":\"cpu\",\"current_sim_slot\":2}]}\n" +
										"===CM===\n{\"cms\":[{\"slot\":2,\"status\":7}]}\n" +
										"===RT===\n{\"exists\":true,\"phase\":7,\"active_req_type\":0,\"epoch\":41,\"dial_start_sec\":1030}\n" +
										"===IF===\n{\"up\":true,\"uptime\":2,\"ipv4-address\":[{}],\"ipv6-address\":[]}\n"
								default:
									select {
									case poll6Hit <- struct{}{}:
									default:
									}
									<-holdPoll6
									// Poll 6+: brand-new session with non-empty assigned IPv4 address -> completes!
									resp = "===MS===\n{\"modems\":[{\"bus\":\"cpu\",\"current_sim_slot\":2}]}\n" +
										"===CM===\n{\"cms\":[{\"slot\":2,\"status\":7}]}\n" +
										"===RT===\n{\"exists\":true,\"phase\":7,\"active_req_type\":0,\"epoch\":41,\"dial_start_sec\":1030}\n" +
										"===IF===\n{\"up\":true,\"uptime\":3,\"ipv4-address\":[{\"address\":\"10.0.0.22\",\"mask\":29}],\"ipv6-address\":[]}\n"
								}
								if resp != "" {
									_, _ = ch.Write([]byte(resp))
								}
								_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: status}))
								return
							case strings.Contains(payload.Cmd, "===MODEM_INFO==="):
								resp = synthetic3CCBatch
							}
							mu.Unlock()
							if resp != "" {
								_, _ = ch.Write([]byte(resp))
							}
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: status}))
							return
						}
					}()
				}
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "verify-guard-test")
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
	conn, _ := router.NewConnector(sqlDB, credSvc, broker, red, logger, router.ConnectorConfig{
		KeepaliveInterval:    time.Second,
		KeepaliveTimeout:     time.Second,
		StandbyProbeInterval: time.Second,
		DialTimeout:          time.Second,
		SwitchGraceWindow:    3 * time.Second,
		SwitchPollInterval:   20 * time.Millisecond,
		SwitchCompletedHold:  50 * time.Millisecond,
		FailbackThreshold:    2,
	})
	_, _ = conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: c1.ID, Enabled: true}})
	sched := router.NewScheduler(conn, broker, router.SchedulerConfig{})
	col := NewCollector(conn, sched, broker, red)

	doneCh := make(chan SwitchOutcome, 1)
	go func() {
		out, err := col.ReconnectDataAndWait(context.Background(), ReconnectDataRequest{Slot: 2, Confirmed: true})
		if err != nil {
			t.Errorf("unexpected reconnect error: %v", err)
		}
		doneCh <- out
	}()

	// Wait until Caller A is mid-dispatch inside WithModemMutex
	select {
	case <-inDispatch:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for caller A inside WithModemMutex dispatch")
	}

	// Queue competing Reconnect, SwitchSIM, and SetSlotType while Caller A holds WithModemMutex
	h := NewHandler(col)
	mux := http.NewServeMux()
	h.Register(mux)
	var (
		wg          sync.WaitGroup
		recBusy     = httptest.NewRecorder()
		switchBusy  = httptest.NewRecorder()
		slotTypBusy = httptest.NewRecorder()
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		mux.ServeHTTP(recBusy, httptest.NewRequest(http.MethodPost, "/api/cellular/reconnect", strings.NewReader(`{"slot":2,"confirmed":true}`)))
	}()
	go func() {
		defer wg.Done()
		mux.ServeHTTP(switchBusy, httptest.NewRequest(http.MethodPost, "/api/cellular/switch-sim", strings.NewReader(`{"target_slot":1,"confirmed":true}`)))
	}()
	go func() {
		defer wg.Done()
		mux.ServeHTTP(slotTypBusy, httptest.NewRequest(http.MethodPost, "/api/cellular/slot-type", strings.NewReader(`{"slot":2,"type":1,"confirmed":true}`)))
	}()

	time.Sleep(40 * time.Millisecond)
	close(releaseDispatch)
	wg.Wait()

	if recBusy.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for queued reconnect, got %d body=%s", recBusy.Code, recBusy.Body.String())
	}
	if switchBusy.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for queued SIM switch during reconnect, got %d body=%s", switchBusy.Code, switchBusy.Body.String())
	}
	if slotTypBusy.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for queued slot-type toggle during reconnect, got %d body=%s", slotTypBusy.Code, slotTypBusy.Body.String())
	}

	select {
	case <-poll1Hit:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for poll 1")
	}

	// Waiting for Poll 6 proves Polls 1..5 (SSH error, missing sections, partial JSON, unchanged session, and empty {} IP object) did NOT complete early.
	select {
	case <-poll6Hit:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for poll 6 after empty-IP poll 5")
	}
	select {
	case premature := <-doneCh:
		t.Fatalf("reconnect completed prematurely before Poll 6 assigned IP: %+v", premature)
	default:
	}

	close(holdPoll6)
	select {
	case out := <-doneCh:
		if !out.OK {
			t.Fatalf("expected reconnect to succeed on Poll 6 with assigned IP, got %+v", out)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for reconnect completion")
	}

	mu.Lock()
	gotPolls := verifyPolls
	gotDisc := disconnectCalls
	gotSw := switchCalls
	gotST := slotTypeCalls
	mu.Unlock()
	if gotDisc != 1 || gotSw != 0 || gotST != 0 {
		t.Fatalf("expected exactly 1 disconnect and 0 competing switches/slot-type calls, got disc=%d sw=%d st=%d", gotDisc, gotSw, gotST)
	}
	if gotPolls < 6 {
		t.Fatalf("expected >= 6 verify polls (rejecting SSH error, missing sections, partial JSON, unchanged epoch, and empty IP object), got %d", gotPolls)
	}
}

func TestReconnectTimeoutRetainsHelperGuardAndMidDispatchCancelRegistersOwnership(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == "pw" {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("bad pass")
		},
	}
	srvCfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	var (
		mu               sync.Mutex
		blockPreflight   = true
		disconnectCalls  int
		switchCalls      int
		preflightEntered = make(chan struct{}, 1)
		releasePreflight = make(chan struct{})
		dispatchEntered  = make(chan struct{}, 1)
		releaseDispatch  = make(chan struct{})
	)
	defer func() {
		select {
		case <-releasePreflight:
		default:
			close(releasePreflight)
		}
		select {
		case <-releaseDispatch:
		default:
			close(releaseDispatch)
		}
	}()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer func() { _ = nc.Close() }()
				_, chans, reqs, err := ssh.NewServerConn(nc, srvCfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for ncCh := range chans {
					if ncCh.ChannelType() != "session" {
						_ = ncCh.Reject(ssh.UnknownChannelType, "nope")
						continue
					}
					ch, reqs2, err := ncCh.Accept()
					if err != nil {
						continue
					}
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
							var resp string
							mu.Lock()
							switch {
							case strings.Contains(payload.Cmd, "===RT1==="):
								shouldBlock := blockPreflight
								mu.Unlock()
								if shouldBlock {
									select {
									case preflightEntered <- struct{}{}:
									default:
									}
									<-releasePreflight
								}
								resp = "===MS===\n{\"modems\":[{\"bus\":\"cpu\",\"current_sim_slot\":2}]}\n" +
									"===IF===\n{\"up\":true,\"uptime\":1800,\"ipv4-address\":[{\"address\":\"10.0.0.10\",\"mask\":29}]}\n" +
									"===RT1===\n{\"exists\":true,\"phase\":0,\"active_req_type\":0,\"epoch\":10,\"dial_start_sec\":0}\n" +
									"===RT2===\n{\"exists\":true,\"phase\":7,\"active_req_type\":0,\"epoch\":39,\"dial_start_sec\":1000}\n"
								_, _ = ch.Write([]byte(resp))
								_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
								return
							case strings.Contains(payload.Cmd, "sh -c") && strings.Contains(payload.Cmd, `"func\":\"disconnect\"`):
								disconnectCalls++
								mu.Unlock()
								select {
								case dispatchEntered <- struct{}{}:
								default:
								}
								<-releaseDispatch
								_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
								return
							case strings.Contains(payload.Cmd, "set_feature_config"):
								switchCalls++
							case strings.Contains(payload.Cmd, "===RT==="):
								// Always return unchanged old session so the short grace window times out.
								resp = "===MS===\n{\"modems\":[{\"bus\":\"cpu\",\"current_sim_slot\":2}]}\n" +
									"===CM===\n{\"cms\":[{\"slot\":2,\"status\":7}]}\n" +
									"===RT===\n{\"exists\":true,\"phase\":7,\"active_req_type\":0,\"epoch\":39,\"dial_start_sec\":1000}\n" +
									"===IF===\n{\"up\":true,\"uptime\":1805,\"ipv4-address\":[{\"address\":\"10.0.0.10\",\"mask\":29}],\"ipv6-address\":[]}\n"
							case strings.Contains(payload.Cmd, "===MODEM_INFO==="):
								resp = synthetic3CCBatch
							}
							mu.Unlock()
							if resp != "" {
								_, _ = ch.Write([]byte(resp))
							}
							_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
							return
						}
					}()
				}
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	dir := t.TempDir()
	vault, _ := crypto.InitVault(dir, "guard-cancel-test")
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
	conn, _ := router.NewConnector(sqlDB, credSvc, broker, red, logger, router.ConnectorConfig{
		KeepaliveInterval:    time.Second,
		KeepaliveTimeout:     time.Second,
		StandbyProbeInterval: time.Second,
		DialTimeout:          time.Second,
		SwitchGraceWindow:    80 * time.Millisecond,
		SwitchPollInterval:   20 * time.Millisecond,
		SwitchCompletedHold:  20 * time.Millisecond,
		FailbackThreshold:    2,
	})
	_, _ = conn.SetEndpoints(context.Background(), []router.EndpointInput{{CredentialID: c1.ID, Enabled: true}})
	sched := router.NewScheduler(conn, broker, router.SchedulerConfig{})
	col := NewCollector(conn, sched, broker, red)
	col.SetReconnectHelperMaxDuration(450 * time.Millisecond)

	// (a) Canceling ctx while read-only preflight is blocked must abort side-effect free.
	preCtx, preCancel := context.WithCancel(context.Background())
	preErrCh := make(chan error, 1)
	go func() {
		_, err := col.ReconnectData(preCtx, ReconnectDataRequest{Slot: 2, Confirmed: true})
		preErrCh <- err
	}()
	select {
	case <-preflightEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for preflight command")
	}
	preCancel()
	select {
	case err := <-preErrCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled on preflight cancel, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for canceled preflight to return")
	}
	close(releasePreflight)

	mu.Lock()
	if disconnectCalls != 0 {
		mu.Unlock()
		t.Fatalf("expected 0 disconnects after preflight cancel, got %d", disconnectCalls)
	}
	blockPreflight = false
	mu.Unlock()
	if col.IsReconnectInFlight() {
		t.Fatal("expected IsReconnectInFlight() == false after side-effect-free preflight cancel")
	}

	// (b) Canceling HTTP r.Context() mid-dispatch must NOT drop transition ownership,
	// and when the short grace window times out (80ms), the helper lifetime guard (450ms)
	// must keep rejecting competing switch-sim and reconnect requests with 409 Conflict until expiry.
	auditDone := make(chan SwitchOutcome, 1)
	col.SetSwitchAuditHook(func(kind string, _ int, _ int, outcome SwitchOutcome) {
		if kind == router.SwitchKindReconnect {
			select {
			case auditDone <- outcome:
			default:
			}
		}
	})

	h := NewHandler(col)
	mux := http.NewServeMux()
	h.Register(mux)

	reqCtx, reqCancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodPost, "/api/cellular/reconnect", strings.NewReader(`{"slot":2,"confirmed":true}`)).WithContext(reqCtx)
	rec := httptest.NewRecorder()
	httpDone := make(chan struct{})
	go func() {
		defer close(httpDone)
		mux.ServeHTTP(rec, req)
	}()

	select {
	case <-dispatchEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for reconnect dispatch to reach mock SSH")
	}
	// Cancel caller HTTP request context while mutating SSH command is in flight.
	reqCancel()
	time.Sleep(20 * time.Millisecond)
	close(releaseDispatch)

	select {
	case <-httpDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for HTTP handler after mid-dispatch cancel")
	}
	if !col.IsReconnectInFlight() {
		t.Fatal("expected IsReconnectInFlight() == true even after mid-dispatch HTTP context cancel")
	}

	// Wait for the short 80ms grace window to time out (reconnect_timeout).
	select {
	case out := <-auditDone:
		if out.OK || out.ErrorCode != "reconnect_timeout" {
			t.Fatalf("expected reconnect_timeout after short grace window, got %+v", out)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for reconnect grace window timeout audit")
	}

	// Even after reconnect_timeout decremented reconnectReconnecting, the 450ms helper guard must remain active.
	if !col.IsReconnectInFlight() {
		t.Fatal("expected helper lifetime guard to keep IsReconnectInFlight() == true after short grace-window timeout")
	}
	swRec := httptest.NewRecorder()
	mux.ServeHTTP(swRec, httptest.NewRequest(http.MethodPost, "/api/cellular/switch-sim", strings.NewReader(`{"target_slot":1,"confirmed":true}`)))
	if swRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for switch-sim during post-timeout helper guard, got %d body=%s", swRec.Code, swRec.Body.String())
	}
	reRec := httptest.NewRecorder()
	mux.ServeHTTP(reRec, httptest.NewRequest(http.MethodPost, "/api/cellular/reconnect", strings.NewReader(`{"slot":2,"confirmed":true}`)))
	if reRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for reconnect during post-timeout helper guard, got %d body=%s", reRec.Code, reRec.Body.String())
	}

	// Once the 450ms helper guard expires, IsReconnectInFlight() must clear.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !col.IsReconnectInFlight() {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if col.IsReconnectInFlight() {
		t.Fatal("expected IsReconnectInFlight() == false once helper guard duration elapsed")
	}
	mu.Lock()
	gotDisc := disconnectCalls
	gotSw := switchCalls
	mu.Unlock()
	if gotDisc != 1 || gotSw != 0 {
		t.Fatalf("expected exactly 1 disconnect and 0 switch_sim commands, got disc=%d sw=%d", gotDisc, gotSw)
	}
}

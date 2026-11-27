package cellular

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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

	// LTE / NSA raw AMBR fallback
	lte := ParseQNWINFO(`+QNWINFO: "FDD LTE","00101","LTE BAND 3",1300`)
	ParseLTEQoSInto(`+QNWCFG: "lte_qos",1,"data",9`, &lte)
	ParseLTEAMBRInto(`+QNWCFG: "lte_ambr","data",300000,150000`, &lte)
	if lte.RAT != "LTE" || *lte.QCI != 9 || lte.AMBRLabel != "APN-AMBR" || *lte.AMBRDownloadRaw != 300000 {
		t.Fatalf("unexpected LTE QoS: %+v", lte)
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
							if strings.Contains(payload.Cmd, "MANUAL_SWITCH") && strings.Contains(payload.Cmd, `"slot":2`) {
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
		t.Fatal("expected MANUAL_SWITCH completion event")
	}

	mu.Lock()
	joined := strings.Join(recordedCmds, "\n")
	mu.Unlock()
	if !strings.Contains(joined, `set_slot_priority_config '{"bus":"cpu","slot_priority":[2,1]}'`) {
		t.Fatalf("expected set_slot_priority_config payload, got:\n%s", joined)
	}
	if !strings.Contains(joined, `switch_event '{"event":"MANUAL_SWITCH","slot":2,"bus":"cpu"}'`) {
		t.Fatalf("expected MANUAL_SWITCH payload, got:\n%s", joined)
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
							if strings.Contains(p.Cmd, "MANUAL_SWITCH") && strings.Contains(p.Cmd, `"slot":2`) {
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

	// 1. If set_slot_priority_config already switched active slot -> skip redundant MANUAL_SWITCH
	pinAutoSwitches.Store(true)
	out1, err := col.SwitchDataSIMAndWait(context.Background(), SwitchSIMRequest{TargetSlot: 2, PinPriority: true, Confirmed: true})
	if err != nil || !out1.OK {
		t.Fatalf("expected pin-only switch to succeed, got out=%+v err=%v", out1, err)
	}
	mu.Lock()
	for _, cmd := range recorded {
		if strings.Contains(cmd, "MANUAL_SWITCH") {
			mu.Unlock()
			t.Fatalf("expected redundant MANUAL_SWITCH to be skipped when priority pin activated target slot")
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
	_, err = col.startSwitchDataSIM(context.Background(), SwitchSIMRequest{TargetSlot: 2, Confirmed: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	supOut := <-ch1
	if supOut.OK || !supOut.Superseded || supOut.ErrorCode != "switch_superseded" {
		t.Fatalf("expected Superseded=true and ErrorCode=switch_superseded, got %+v", supOut)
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

	// PollSlowQoS must discard Slot 1's NR5G-SA / 4000 Mbps result and re-poll Slot 2's LTE / 500 (raw)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snap := col.CurrentSnapshot(24)
		if snap.QoS != nil && snap.QoS.RAT == "LTE" && snap.QoS.AMBRDownload == "500 (raw)" {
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
		if cur.QoS != nil && cur.QoS.RAT == "LTE" && cur.QoS.AMBRDownload == "500 (raw)" {
			return
		}
		if cur.QoS != nil && cur.QoS.RAT == "NR5G-SA" {
			t.Fatalf("slot-1 NR5G-SA QoS leaked onto slot-2 snapshot: %+v", cur.QoS)
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for slot-2 LTE QoS, final snap=%+v", col.CurrentSnapshot(24))
}

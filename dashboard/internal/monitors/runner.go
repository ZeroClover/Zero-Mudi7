package monitors

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"zero-mudi7/dashboard/internal/common"
	"zero-mudi7/dashboard/internal/router"
)

// BatchRunner abstracts Connector.RunProbeBatch so runner/manager unit tests can inject mock routers cleanly.
type BatchRunner interface {
	RunProbeBatch(ctx context.Context, script string, deadline time.Duration, maxOutputBytes int) (router.ProbeBatchResult, error)
}

// BatchMetadata represents the parsed META line emitted at the start of a router probe batch.
type BatchMetadata struct {
	Slot        int
	Up          bool
	Interface   string
	IPv4        string
	IPv6        string
	DNSv4       string
	DNSv6       string
	IsDefault   bool
	TelemetryOK bool
	PausedHint  string // "" | PausedTelemetryUnavailable
}

// BatchProbeOutcome represents the parsed outcome for a single probe in a batch.
type BatchProbeOutcome struct {
	Index      int
	State      string // "pass" | "degraded" | "fail"
	Reason     string
	LatencyMS  int
	HTTPStatus int
	LossPct    int
	ResolvedIP string
}

// BatchExecution captures the complete parsed result of running one Monitor round.
type BatchExecution struct {
	Meta         BatchMetadata
	Probes       []BatchProbeOutcome
	PausedReason string // "" | PausedRouterUnreachable | PausedTelemetryUnavailable
	Err          error
}

// ProbeEffectiveBudgetSec returns the bounded per-probe timeout budget used for /usr/bin/timeout.
func ProbeEffectiveBudgetSec(executor string, p ProbeConfig) int {
	switch p.Type {
	case ProbeTypeHTTP:
		return p.HTTPTimeoutSec + 2
	case ProbeTypeDNS:
		return p.DNSTimeoutSec + 2
	case ProbeTypeTCP:
		return p.TCPTimeoutSec + 2
	case ProbeTypeICMP:
		dnsBudget := 0
		if executor == ExecutorRouterCellular && !IsValidIPLiteral(p.Target) {
			dnsBudget = p.ICMPTimeoutSec
		}
		cnt := p.Count
		if cnt < 1 {
			cnt = 1
		}
		return (cnt - 1) + p.ICMPTimeoutSec + dnsBudget + 2
	default:
		return 5
	}
}

// MonitorRoundTimeout returns the Go SSH deadline = max(effective_budget_sec) + 7s + 5s.
func MonitorRoundTimeout(cfg MonitorConfig) (routerWaitSec int, sshDeadline time.Duration) {
	maxBudget := 5
	for _, p := range cfg.Probes {
		if b := ProbeEffectiveBudgetSec(cfg.Executor, p); b > maxBudget {
			maxBudget = b
		}
	}
	routerWaitSec = maxBudget + 7
	sshDeadline = time.Duration(routerWaitSec+5) * time.Second
	return routerWaitSec, sshDeadline
}

const luaDNSCodecAndProbeSource = `
local math = math
local string = string
local table = table

local function u16be(hi, lo)
  return hi * 256 + lo
end

local function enc_u16(v)
  v = math.floor(v) % 65536
  return string.char(math.floor(v / 256), v % 256)
end

local function enc_qname(host)
  host = host:gsub("%.+$", "")
  if host == "" then
    return string.char(0)
  end
  local out = {}
  for lbl in host:gmatch("[^%.]+") do
    if #lbl == 0 or #lbl > 63 then
      return nil
    end
    out[#out + 1] = string.char(#lbl) .. lbl
  end
  out[#out + 1] = string.char(0)
  return table.concat(out)
end

local function skip_name(pkt, pos)
  local n = #pkt
  local jumps = 0
  while pos <= n do
    local len = string.byte(pkt, pos)
    if len == 0 then
      return pos + 1
    elseif len >= 192 then
      if pos + 1 > n then
        return nil
      end
      return pos + 2
    elseif len <= 63 then
      pos = pos + 1 + len
    else
      return nil
    end
    jumps = jumps + 1
    if jumps > 128 then
      return nil
    end
  end
  return nil
end

local function build_dns_query(txid, qname, qtype)
  local qn = enc_qname(qname)
  if not qn then
    return nil
  end
  -- Header: ID, RD=1 (0x0100), QDCOUNT=1, AN/NS/AR=0
  return enc_u16(txid) .. "\001\000\000\001\000\000\000\000\000\000" .. qn .. enc_u16(qtype) .. "\000\001"
end

local function parse_dns_response(pkt, expected_txid, want_qtype)
  if type(pkt) ~= "string" or #pkt < 12 then
    return nil, "dns"
  end
  local b1, b2, b3, b4 = string.byte(pkt, 1, 4)
  local txid = u16be(b1, b2)
  if txid ~= expected_txid then
    return nil, "dns"
  end
  local qr = math.floor(b3 / 128) % 2
  local tc = math.floor(b3 / 2) % 2
  local rcode = b4 % 16
  if qr ~= 1 then
    return nil, "dns"
  end
  if tc == 1 then
    return nil, "dns_truncated"
  end
  local qdcount = u16be(string.byte(pkt, 5, 6))
  local ancount = u16be(string.byte(pkt, 7, 8))
  if rcode ~= 0 then
    return nil, "dns"
  end
  local pos = 13
  for _ = 1, qdcount do
    local np = skip_name(pkt, pos)
    if not np or np + 3 > #pkt then
      return nil, "dns"
    end
    pos = np + 4
  end
  local addrs = {}
  for _ = 1, ancount do
    local np = skip_name(pkt, pos)
    if not np or np + 9 > #pkt then
      break
    end
    local rtype = u16be(string.byte(pkt, np, np + 1))
    local rclass = u16be(string.byte(pkt, np + 2, np + 3))
    local rdlen = u16be(string.byte(pkt, np + 8, np + 9))
    local rdata_start = np + 10
    local rdata_end = rdata_start + rdlen - 1
    if rdata_end > #pkt then
      break
    end
    if rclass == 1 and rtype == want_qtype then
      if rtype == 1 and rdlen == 4 then
        local o1, o2, o3, o4 = string.byte(pkt, rdata_start, rdata_end)
        addrs[#addrs + 1] = string.format("%d.%d.%d.%d", o1, o2, o3, o4)
      elseif rtype == 28 and rdlen == 16 then
        local parts = {}
        for k = 0, 14, 2 do
          local x1, x2 = string.byte(pkt, rdata_start + k, rdata_start + k + 1)
          parts[#parts + 1] = string.format("%04x", u16be(x1, x2))
        end
        addrs[#addrs + 1] = table.concat(parts, ":")
      end
    end
    pos = rdata_end + 1
  end
  return { rcode = rcode, ancount = ancount, addrs = addrs }, nil
end

_G.__mudi_dns_codec = {
  build_query = build_dns_query,
  parse_response = parse_dns_response,
}

if arg and arg[1] and arg[1] ~= "--codec-only" then
  local nixio = require("nixio")
  local socket = require("socket")
  local mode = arg[1]

  local function fam_of_ip(ip)
    if ip and ip:find(":", 1, true) then
      return "inet6"
    end
    return "inet"
  end

  local function read_exact_tcp(sock, want_len, deadline)
    local buf = {}
    local total = 0
    while total < want_len do
      local rem_ms = math.floor((deadline - socket.gettime()) * 1000)
      if rem_ms <= 0 then
        return nil, "timeout"
      end
      local fds = { { fd = sock, events = nixio.poll_flags("in", "err", "hup") } }
      local ok = nixio.poll(fds, rem_ms)
      if not ok or ok == 0 then
        return nil, "timeout"
      end
      local chunk, code = sock:recv(want_len - total)
      if not chunk then
        if code == 11 or code == 4 then
          -- EAGAIN / EINTR
        else
          return nil, "dns"
        end
      elseif #chunk == 0 then
        return nil, "dns"
      else
        buf[#buf + 1] = chunk
        total = total + #chunk
      end
    end
    return table.concat(buf), nil
  end

  local function send_all_tcp(sock, data, deadline)
    local off = 1
    while off <= #data do
      local rem_ms = math.floor((deadline - socket.gettime()) * 1000)
      if rem_ms <= 0 then
        return false, "timeout"
      end
      local fds = { { fd = sock, events = nixio.poll_flags("out", "err", "hup") } }
      local ok = nixio.poll(fds, rem_ms)
      if not ok or ok == 0 then
        return false, "timeout"
      end
      local sent, code = sock:send(data:sub(off))
      if not sent then
        if code ~= 11 and code ~= 4 then
          return false, "dns"
        end
      elseif sent == 0 then
        return false, "dns"
      else
        off = off + sent
      end
    end
    return true, nil
  end

  local function dns_query_once(server_ip, dev, qname, qtype_num, transport, deadline)
    local fam = fam_of_ip(server_ip)
    local stype = (transport == "tcp") and "stream" or "dgram"
    local sock, serr = nixio.socket(fam, stype)
    if not sock then
      return nil, "dns"
    end
    local function cleanup()
      pcall(function() sock:close() end)
    end
    if dev and dev ~= "" then
      local b_ok = sock:setsockopt("socket", "bindtodevice", dev)
      if not b_ok then
        cleanup()
        return nil, "interface_down"
      end
    end
    sock:setblocking(false)
    local txid = math.floor((socket.gettime() * 100000) % 65535) + 1
    local wire = build_dns_query(txid, qname, qtype_num)
    if not wire then
      cleanup()
      return nil, "dns"
    end

    if transport == "tcp" then
      local cok, ccode = sock:connect(server_ip, 53)
      if not cok then
        if ccode ~= 115 then
          cleanup()
          return nil, "connect"
        end
        local rem_ms = math.floor((deadline - socket.gettime()) * 1000)
        if rem_ms <= 0 then
          cleanup()
          return nil, "timeout"
        end
        local fds = { { fd = sock, events = nixio.poll_flags("out", "err", "hup") } }
        local pok = nixio.poll(fds, rem_ms)
        if not pok or pok == 0 then
          cleanup()
          return nil, "timeout"
        end
        local soerr = sock:getopt("socket", "error")
        if soerr and soerr ~= 0 then
          cleanup()
          return nil, "connect"
        end
      end
      local framed = enc_u16(#wire) .. wire
      local sok, send_err = send_all_tcp(sock, framed, deadline)
      if not sok then
        cleanup()
        return nil, send_err
      end
      local len_hdr, lerr = read_exact_tcp(sock, 2, deadline)
      if not len_hdr then
        cleanup()
        return nil, lerr
      end
      local resp_len = u16be(string.byte(len_hdr, 1, 2))
      if resp_len < 12 or resp_len > 65535 then
        cleanup()
        return nil, "dns"
      end
      local pkt, perr = read_exact_tcp(sock, resp_len, deadline)
      cleanup()
      if not pkt then
        return nil, perr
      end
      return parse_dns_response(pkt, txid, qtype_num)
    else
      local cok = sock:connect(server_ip, 53)
      if not cok then
        cleanup()
        return nil, "dns"
      end
      local sent = sock:send(wire)
      if not sent then
        cleanup()
        return nil, "dns"
      end
      while true do
        local rem_ms = math.floor((deadline - socket.gettime()) * 1000)
        if rem_ms <= 0 then
          cleanup()
          return nil, "timeout"
        end
        local fds = { { fd = sock, events = nixio.poll_flags("in", "err", "hup") } }
        local pok = nixio.poll(fds, rem_ms)
        if not pok or pok == 0 then
          cleanup()
          return nil, "timeout"
        end
        local pkt, rcode = sock:recv(4096)
        if pkt then
          local parsed, perr = parse_dns_response(pkt, txid, qtype_num)
          if parsed then
            cleanup()
            return parsed, nil
          elseif perr == "dns_truncated" then
            cleanup()
            return nil, "dns_truncated"
          elseif #pkt >= 12 then
            local b1, b2 = string.byte(pkt, 1, 2)
            if u16be(b1, b2) == txid then
              cleanup()
              return nil, perr or "dns"
            end
          end
        elseif rcode ~= 11 and rcode ~= 4 then
          cleanup()
          return nil, "dns"
        end
      end
    end
  end

  local function pick_carrier_dns(has_v4, has_v6, dns_v4, dns_v6)
    if has_v4 and dns_v4 ~= "" then
      return dns_v4
    end
    if has_v6 and dns_v6 ~= "" then
      return dns_v6
    end
    return nil
  end

  local function resolve_cellular(dev, host, has_v4, has_v6, dns_v4, dns_v6, deadline)
    local server_ip = pick_carrier_dns(has_v4, has_v6, dns_v4, dns_v6)
    if not server_ip then
      return nil, "dns_server_unavailable"
    end
    if has_v4 and has_v6 then
      local r4, err4 = dns_query_once(server_ip, dev, host, 1, "udp", deadline)
      if r4 and r4.addrs and #r4.addrs > 0 then
        return r4.addrs[1], nil
      end
      if err4 == "timeout" then
        return nil, "timeout"
      end
      local r6, err6 = dns_query_once(server_ip, dev, host, 28, "udp", deadline)
      if r6 and r6.addrs and #r6.addrs > 0 then
        return r6.addrs[1], nil
      end
      return nil, err6 or err4 or "dns"
    elseif has_v4 then
      local r4, err4 = dns_query_once(server_ip, dev, host, 1, "udp", deadline)
      if r4 and r4.addrs and #r4.addrs > 0 then
        return r4.addrs[1], nil
      end
      return nil, err4 or "dns"
    elseif has_v6 then
      local r6, err6 = dns_query_once(server_ip, dev, host, 28, "udp", deadline)
      if r6 and r6.addrs and #r6.addrs > 0 then
        return r6.addrs[1], nil
      end
      return nil, err6 or "dns"
    end
    return nil, "address_family_unavailable"
  end

  if mode == "resolve" then
    -- args: dev, host, has_v4("1"|"0"), has_v6("1"|"0"), dns_v4, dns_v6, timeout_sec
    local dev = arg[2] or ""
    local host = arg[3] or ""
    local has_v4 = (arg[4] == "1")
    local has_v6 = (arg[5] == "1")
    local dns_v4 = arg[6] or ""
    local dns_v6 = arg[7] or ""
    local timeout_sec = tonumber(arg[8]) or 5
    local t0 = socket.gettime()
    local ip, rerr = resolve_cellular(dev, host, has_v4, has_v6, dns_v4, dns_v6, t0 + timeout_sec)
    local ms = math.floor((socket.gettime() - t0) * 1000 + 0.5)
    if not ip then
      print("ERR|" .. (rerr or "dns") .. "|" .. tostring(ms))
    else
      print("OK|" .. ip .. "|" .. tostring(ms))
    end
  elseif mode == "dns" then
    -- args: idx, executor, dev, qname, rtype, server, transport, timeout_sec, has_v4, has_v6, dns_v4, dns_v6
    local idx = arg[2]
    local exec_mode = arg[3]
    local dev = arg[4] or ""
    local qname = arg[5]
    local rtype = arg[6]
    local server = arg[7]
    local transport = arg[8]
    local timeout_sec = tonumber(arg[9]) or 3
    local has_v4 = (arg[10] == "1")
    local has_v6 = (arg[11] == "1")
    local dns_v4 = arg[12] or ""
    local dns_v6 = arg[13] or ""

    local t0 = socket.gettime()
    local server_ip = server
    if exec_mode == "router_cellular" then
      if server == "carrier" then
        server_ip = pick_carrier_dns(has_v4, has_v6, dns_v4, dns_v6)
        if not server_ip then
          print(string.format("PROBE|%s|fail|dns_server_unavailable|0|0||", idx))
          return
        end
      else
        local sfam = fam_of_ip(server)
        if (sfam == "inet" and not has_v4) or (sfam == "inet6" and not has_v6) then
          print(string.format("PROBE|%s|fail|address_family_unavailable|0|0||", idx))
          return
        end
      end
    else
      dev = ""
    end

    local qtype_num = (rtype == "AAAA") and 28 or 1
    local res, derr = dns_query_once(server_ip, dev, qname, qtype_num, transport, t0 + timeout_sec)
    local ms = math.floor((socket.gettime() - t0) * 1000 + 0.5)
    if not res then
      print(string.format("PROBE|%s|fail|%s|%d|0||", idx, derr or "dns", ms))
      return
    end
    if res.rcode == 0 and res.ancount >= 1 then
      local first_ip = (res.addrs and res.addrs[1]) or ""
      print(string.format("PROBE|%s|pass|ok|%d|0||%s", idx, ms, first_ip))
    else
      print(string.format("PROBE|%s|fail|dns|%d|0||", idx, ms))
    end
  elseif mode == "tcp" then
    -- args: idx, executor, dev, host, port, timeout_sec, is_ip("1"|"0"), has_v4, has_v6, dns_v4, dns_v6
    local idx = arg[2]
    local exec_mode = arg[3]
    local dev = arg[4] or ""
    local host = arg[5]
    local port = tonumber(arg[6]) or 80
    local timeout_sec = tonumber(arg[7]) or 3
    local is_ip = (arg[8] == "1")
    local has_v4 = (arg[9] == "1")
    local has_v6 = (arg[10] == "1")
    local dns_v4 = arg[11] or ""
    local dns_v6 = arg[12] or ""

    local t0 = socket.gettime()
    local deadline = t0 + timeout_sec
    local target_ip = host
    local fam = fam_of_ip(host)

    if exec_mode == "router_cellular" then
      if is_ip then
        if (fam == "inet" and not has_v4) or (fam == "inet6" and not has_v6) then
          print(string.format("PROBE|%s|fail|address_family_unavailable|0|0||", idx))
          return
        end
      else
        local rip, rerr = resolve_cellular(dev, host, has_v4, has_v6, dns_v4, dns_v6, deadline)
        if not rip then
          local ms = math.floor((socket.gettime() - t0) * 1000 + 0.5)
          print(string.format("PROBE|%s|fail|%s|%d|0||", idx, rerr or "dns", ms))
          return
        end
        target_ip = rip
        fam = fam_of_ip(target_ip)
      end
    else
      dev = ""
      if not is_ip then
        local ai = nixio.getaddrinfo(host)
        if not ai or #ai == 0 then
          local ms = math.floor((socket.gettime() - t0) * 1000 + 0.5)
          print(string.format("PROBE|%s|fail|dns|%d|0||", idx, ms))
          return
        end
        target_ip = ai[1].address
        fam = ai[1].family or fam_of_ip(target_ip)
      end
    end

    local sock = nixio.socket(fam, "stream")
    if not sock then
      local ms = math.floor((socket.gettime() - t0) * 1000 + 0.5)
      print(string.format("PROBE|%s|fail|connect|%d|0||", idx, ms))
      return
    end
    if dev ~= "" then
      local b_ok = sock:setsockopt("socket", "bindtodevice", dev)
      if not b_ok then
        sock:close()
        local ms = math.floor((socket.gettime() - t0) * 1000 + 0.5)
        print(string.format("PROBE|%s|fail|interface_down|%d|0||", idx, ms))
        return
      end
    end
    sock:setblocking(false)
    local cok, ccode = sock:connect(target_ip, port)
    if not cok then
      if ccode ~= 115 then
        sock:close()
        local ms = math.floor((socket.gettime() - t0) * 1000 + 0.5)
        print(string.format("PROBE|%s|fail|connect|%d|0||%s", idx, ms, target_ip))
        return
      end
      local rem_ms = math.floor((deadline - socket.gettime()) * 1000)
      if rem_ms <= 0 then
        sock:close()
        local ms = math.floor((socket.gettime() - t0) * 1000 + 0.5)
        print(string.format("PROBE|%s|fail|timeout|%d|0||%s", idx, ms, target_ip))
        return
      end
      local fds = { { fd = sock, events = nixio.poll_flags("out", "err", "hup") } }
      local pok = nixio.poll(fds, rem_ms)
      if not pok or pok == 0 then
        sock:close()
        local ms = math.floor((socket.gettime() - t0) * 1000 + 0.5)
        print(string.format("PROBE|%s|fail|timeout|%d|0||%s", idx, ms, target_ip))
        return
      end
      local soerr = sock:getopt("socket", "error")
      if soerr and soerr ~= 0 then
        sock:close()
        local ms = math.floor((socket.gettime() - t0) * 1000 + 0.5)
        print(string.format("PROBE|%s|fail|connect|%d|0||%s", idx, ms, target_ip))
        return
      end
    end
    sock:close()
    local ms = math.floor((socket.gettime() - t0) * 1000 + 0.5)
    print(string.format("PROBE|%s|pass|ok|%d|0||%s", idx, ms, target_ip))
  end
end
`

// BuildProbeBatchScript builds a self-contained, zero-file POSIX shell script executed via `sh -s`.
func BuildProbeBatchScript(cfg MonitorConfig) string {
	var sb strings.Builder
	sb.WriteString("set -u\n")

	needsLua := false
	for _, p := range cfg.Probes {
		switch p.Type {
		case ProbeTypeDNS, ProbeTypeTCP:
			needsLua = true
		case ProbeTypeHTTP:
			if cfg.Executor == ExecutorRouterCellular {
				u, _ := url.Parse(p.URL)
				if u != nil && !IsValidIPLiteral(u.Hostname()) {
					needsLua = true
				}
			}
		case ProbeTypeICMP:
			if cfg.Executor == ExecutorRouterCellular && !IsValidIPLiteral(p.Target) {
				needsLua = true
			}
		}
	}

	if needsLua {
		sb.WriteString("LUA_HELPER=")
		sb.WriteString(shellSingleQuote(luaDNSCodecAndProbeSource))
		sb.WriteByte('\n')
	}

	if cfg.Executor == ExecutorRouterCellular {
		sb.WriteString(`
MODEM_JSON=$(/usr/bin/timeout 3 /bin/ubus -t 2 call cellular.modem status '{}' 2>/dev/null)
MODEM_RC=$?
if [ "$MODEM_RC" -eq 124 ] || [ "$MODEM_RC" -eq 137 ] || [ "$MODEM_RC" -eq 143 ]; then
  printf 'META_ERR|ubus_timeout\n'
  exit 0
fi
if [ "$MODEM_RC" -ne 0 ] || [ -z "$MODEM_JSON" ]; then
  printf 'META_ERR|ubus_failed\n'
  exit 0
fi

IFACE_JSON=$(/usr/bin/timeout 3 /bin/ubus -t 2 call network.interface.modem_cpu status '{}' 2>/dev/null)
IFACE_RC=$?
if [ "$IFACE_RC" -eq 124 ] || [ "$IFACE_RC" -eq 137 ] || [ "$IFACE_RC" -eq 143 ]; then
  printf 'META_ERR|ubus_timeout\n'
  exit 0
fi
if [ "$IFACE_RC" -ne 0 ] || [ -z "$IFACE_JSON" ]; then
  printf 'META_ERR|ubus_failed\n'
  exit 0
fi

SLOT=$(printf '%s' "$MODEM_JSON" | /usr/bin/jsonfilter -e '@.modems[0].current_sim_slot' 2>/dev/null || true)
SLOT_TYPE=$(printf '%s' "$MODEM_JSON" | /usr/bin/jsonfilter -t '@.modems[0].current_sim_slot' 2>/dev/null || true)
UP_VAL=$(printf '%s' "$IFACE_JSON" | /usr/bin/jsonfilter -e '@.up' 2>/dev/null || true)
UP_TYPE=$(printf '%s' "$IFACE_JSON" | /usr/bin/jsonfilter -t '@.up' 2>/dev/null || true)
if { [ "$SLOT_TYPE" != "int" ] && [ "$SLOT_TYPE" != "number" ]; } || { [ "$SLOT" != "1" ] && [ "$SLOT" != "2" ]; } || [ "$UP_TYPE" != "boolean" ] || { [ "$UP_VAL" != "true" ] && [ "$UP_VAL" != "false" ]; }; then
  printf 'META_ERR|ubus_invalid\n'
  exit 0
fi

DEV=$(printf '%s' "$IFACE_JSON" | /usr/bin/jsonfilter -e '@.l3_device' 2>/dev/null | head -n 1 || true)
IPV4=$(printf '%s' "$IFACE_JSON" | /usr/bin/jsonfilter -e '@["ipv4-address"][0].address' 2>/dev/null | head -n 1 || true)
IPV6=$(printf '%s' "$IFACE_JSON" | /usr/bin/jsonfilter -e '@["ipv6-address"][0].address' 2>/dev/null | head -n 1 || true)
DNS_V4=""
DNS_V6=""
for d in $(printf '%s' "$IFACE_JSON" | /usr/bin/jsonfilter -e '@["dns-server"][*]' 2>/dev/null || true); do
  case "$d" in
    *:*)
      if [ -z "$DNS_V6" ]; then DNS_V6="$d"; fi
      ;;
    *.*)
      if [ -z "$DNS_V4" ]; then DNS_V4="$d"; fi
      ;;
  esac
done
if [ -z "$DNS_V4" ] || [ -z "$DNS_V6" ]; then
  for d in $(printf '%s' "$IFACE_JSON" | /usr/bin/jsonfilter -e '@.inactive["dns-server"][*]' 2>/dev/null || true); do
    case "$d" in
      *:*)
        if [ -z "$DNS_V6" ]; then DNS_V6="$d"; fi
        ;;
      *.*)
        if [ -z "$DNS_V4" ]; then DNS_V4="$d"; fi
        ;;
    esac
  done
fi

printf 'META|%s|%s|%s|%s|%s|%s|%s\n' "$SLOT" "$UP_VAL" "$DEV" "$IPV4" "$IPV6" "$DNS_V4" "$DNS_V6"
if [ "$UP_VAL" != "true" ] || [ -z "$DEV" ] || { [ -z "$IPV4" ] && [ -z "$IPV6" ]; }; then
  exit 0
fi
HAS_V4=0; [ -n "$IPV4" ] && HAS_V4=1
HAS_V6=0; [ -n "$IPV6" ] && HAS_V6=1
`)
	} else {
		sb.WriteString(`
MODEM_JSON=$(/usr/bin/timeout 3 /bin/ubus -t 2 call cellular.modem status '{}' 2>/dev/null || true)
SLOT=$(printf '%s' "$MODEM_JSON" | /usr/bin/jsonfilter -e '@.modems[0].current_sim_slot' 2>/dev/null || true)
if [ "$SLOT" != "1" ] && [ "$SLOT" != "2" ]; then
  SLOT=0
fi
DEV=""
IPV4=""
IPV6=""
DNS_V4=""
DNS_V6=""
HAS_V4=1
HAS_V6=1
printf 'META|%s|default|||||\n' "$SLOT"
`)
	}

	sb.WriteString("\nPIDS=\"\"\n")
	for idx, p := range cfg.Probes {
		writeProbeSubshell(&sb, idx, cfg.Executor, p)
		sb.WriteString("PIDS=\"$PIDS $!\"\n")
	}

	sb.WriteString(`
for pid in $PIDS; do
  wait "$pid" 2>/dev/null || true
done
exit 0
`)
	return sb.String()
}

func writeProbeSubshell(sb *strings.Builder, idx int, executor string, p ProbeConfig) {
	budget := ProbeEffectiveBudgetSec(executor, p)
	sb.WriteString("(\n")
	switch p.Type {
	case ProbeTypeHTTP:
		u, _ := url.Parse(p.URL)
		host := u.Hostname()
		port := u.Port()
		if port == "" {
			if strings.EqualFold(u.Scheme, "https") {
				port = "443"
			} else {
				port = "80"
			}
		}
		isIP := IsValidIPLiteral(host)
		isV6 := isIP && strings.ContainsRune(host, ':')

		sb.WriteString(fmt.Sprintf("  IDX=%d\n", idx))
		sb.WriteString("  HOST=" + shellSingleQuote(host) + "\n")
		sb.WriteString("  PORT=" + shellSingleQuote(port) + "\n")
		sb.WriteString("  URL_ESC=" + shellSingleQuote(curlConfigEscape(p.URL)) + "\n")
		sb.WriteString(fmt.Sprintf("  TIMEOUT_SEC=%d\n", p.HTTPTimeoutSec))
		sb.WriteString(fmt.Sprintf("  BUDGET=%d\n", budget))
		sb.WriteString("  RESOLVE_MS=0\n")
		sb.WriteString("  RESOLVED_IP=\"\"\n")

		if executor == ExecutorRouterCellular {
			if isIP {
				if isV6 {
					sb.WriteString("  if [ \"$HAS_V6\" != \"1\" ]; then printf 'PROBE|%d|fail|address_family_unavailable|0|0||\\n' \"$IDX\"; exit 0; fi\n")
				} else {
					sb.WriteString("  if [ \"$HAS_V4\" != \"1\" ]; then printf 'PROBE|%d|fail|address_family_unavailable|0|0||\\n' \"$IDX\"; exit 0; fi\n")
				}
				sb.WriteString("  RESOLVED_IP=" + shellSingleQuote(host) + "\n")
				sb.WriteString("  REM_SEC=\"$TIMEOUT_SEC\"\n")
			} else {
				sb.WriteString("  R_OUT=$(printf '%s\\n' \"$LUA_HELPER\" | /usr/bin/timeout \"$BUDGET\" /usr/bin/lua - resolve \"$DEV\" \"$HOST\" \"$HAS_V4\" \"$HAS_V6\" \"$DNS_V4\" \"$DNS_V6\" \"$TIMEOUT_SEC\" 2>/dev/null || true)\n")
				sb.WriteString("  R_KIND=$(printf '%s' \"$R_OUT\" | cut -d'|' -f1)\n")
				sb.WriteString("  R_VAL=$(printf '%s' \"$R_OUT\" | cut -d'|' -f2)\n")
				sb.WriteString("  RESOLVE_MS=$(printf '%s' \"$R_OUT\" | cut -d'|' -f3)\n")
				sb.WriteString("  [ -z \"$RESOLVE_MS\" ] && RESOLVE_MS=0\n")
				sb.WriteString("  if [ \"$R_KIND\" != \"OK\" ] || [ -z \"$R_VAL\" ]; then\n")
				sb.WriteString("    [ -z \"$R_VAL\" ] && R_VAL=\"dns\"\n")
				sb.WriteString("    printf 'PROBE|%d|fail|%s|%s|0||\\n' \"$IDX\" \"$R_VAL\" \"$RESOLVE_MS\"\n")
				sb.WriteString("    exit 0\n")
				sb.WriteString("  fi\n")
				sb.WriteString("  RESOLVED_IP=\"$R_VAL\"\n")
				sb.WriteString("  REM_SEC=$(awk -v t=\"$TIMEOUT_SEC\" -v r=\"$RESOLVE_MS\" 'BEGIN{v=t-(r/1000.0); if(v<0.2) v=0.2; printf \"%.3f\", v}')\n")
				sb.WriteString("  case \"$RESOLVED_IP\" in\n")
				sb.WriteString("    *:*) RESOLVE_SPEC=\"$HOST:$PORT:[$RESOLVED_IP]\" ;;\n")
				sb.WriteString("    *)   RESOLVE_SPEC=\"$HOST:$PORT:$RESOLVED_IP\" ;;\n")
				sb.WriteString("  esac\n")
			}
		} else {
			sb.WriteString("  REM_SEC=\"$TIMEOUT_SEC\"\n")
		}

		sb.WriteString("  CFG=$(printf 'globoff\\nurl = \"%s\"\\n' \"$URL_ESC\")\n")
		if p.Method == "HEAD" {
			sb.WriteString("  CFG=$(printf '%s\\nhead\\n' \"$CFG\")\n")
		}
		if executor == ExecutorRouterCellular {
			if isIP {
				sb.WriteString("  CFG=$(printf '%s\\ninterface = \"%s\"\\n' \"$CFG\" \"$DEV\")\n")
			} else {
				sb.WriteString("  CFG=$(printf '%s\\ninterface = \"%s\"\\nresolve = \"%s\"\\n' \"$CFG\" \"$DEV\" \"$RESOLVE_SPEC\")\n")
			}
		}
		sb.WriteString("  CURL_OUT=$(printf '%s\\n' \"$CFG\" | /usr/bin/timeout \"$BUDGET\" /usr/bin/curl -q --noproxy '*' -sS -o /dev/null --connect-timeout \"$REM_SEC\" --max-time \"$REM_SEC\" -w '%{http_code} %{time_total}' -K - 2>/dev/null)\n")
		sb.WriteString("  CURL_RC=$?\n")
		sb.WriteString("  if [ \"$CURL_RC\" -ne 0 ]; then\n")
		sb.WriteString("    ERR_REASON=\"connect\"\n")
		sb.WriteString("    case \"$CURL_RC\" in\n")
		sb.WriteString("      6) ERR_REASON=\"dns\" ;;\n")
		sb.WriteString("      7) ERR_REASON=\"connect\" ;;\n")
		sb.WriteString("      28|124|137|143) ERR_REASON=\"timeout\" ;;\n")
		sb.WriteString("      35|51|56|60) ERR_REASON=\"tls\" ;;\n")
		sb.WriteString("    esac\n")
		sb.WriteString("    TIME_TOT=$(printf '%s' \"$CURL_OUT\" | awk '{print $2}')\n")
		sb.WriteString("    TOT_MS=$(awk -v r=\"$RESOLVE_MS\" -v c=\"$TIME_TOT\" -v rem=\"$REM_SEC\" 'BEGIN{if(c!=\"\" && c+0>0){printf \"%d\", r + (c*1000) + 0.5}else if(r>0){printf \"%d\", r + (rem*1000) + 0.5}else{printf \"%d\", (rem*1000) + 0.5}}')\n")
		sb.WriteString("    printf 'PROBE|%d|fail|%s|%s|0||%s\\n' \"$IDX\" \"$ERR_REASON\" \"$TOT_MS\" \"$RESOLVED_IP\"\n")
		sb.WriteString("    exit 0\n")
		sb.WriteString("  fi\n")
		sb.WriteString("  HTTP_CODE=$(printf '%s' \"$CURL_OUT\" | awk '{print $1}')\n")
		sb.WriteString("  TIME_TOT=$(printf '%s' \"$CURL_OUT\" | awk '{print $2}')\n")
		sb.WriteString("  TOT_MS=$(awk -v r=\"$RESOLVE_MS\" -v c=\"$TIME_TOT\" 'BEGIN{printf \"%d\", r + (c*1000) + 0.5}')\n")
		sb.WriteString("  [ -z \"$HTTP_CODE\" ] && HTTP_CODE=0\n")
		sb.WriteString("  printf 'PROBE|%d|http|%s|%s|%s||%s\\n' \"$IDX\" \"$HTTP_CODE\" \"$TOT_MS\" \"$HTTP_CODE\" \"$RESOLVED_IP\"\n")

	case ProbeTypeDNS:
		sb.WriteString(fmt.Sprintf(
			"  printf '%%s\\n' \"$LUA_HELPER\" | /usr/bin/timeout %d /usr/bin/lua - dns %d %s \"$DEV\" %s %s %s %s %d \"$HAS_V4\" \"$HAS_V6\" \"$DNS_V4\" \"$DNS_V6\" 2>/dev/null || printf 'PROBE|%d|fail|timeout|%d|0||\\n'\n",
			budget, idx,
			shellSingleQuote(executor),
			shellSingleQuote(p.QueryName),
			shellSingleQuote(p.RecordType),
			shellSingleQuote(p.Server),
			shellSingleQuote(p.Transport),
			p.DNSTimeoutSec,
			idx, p.DNSTimeoutSec*1000,
		))

	case ProbeTypeTCP:
		isIP := "0"
		if IsValidIPLiteral(p.Host) {
			isIP = "1"
		}
		sb.WriteString(fmt.Sprintf(
			"  printf '%%s\\n' \"$LUA_HELPER\" | /usr/bin/timeout %d /usr/bin/lua - tcp %d %s \"$DEV\" %s %d %d %s \"$HAS_V4\" \"$HAS_V6\" \"$DNS_V4\" \"$DNS_V6\" 2>/dev/null || printf 'PROBE|%d|fail|timeout|%d|0||\\n'\n",
			budget, idx,
			shellSingleQuote(executor),
			shellSingleQuote(p.Host),
			p.Port,
			p.TCPTimeoutSec,
			isIP,
			idx, p.TCPTimeoutSec*1000,
		))

	case ProbeTypeICMP:
		isIP := IsValidIPLiteral(p.Target)
		isV6 := isIP && strings.ContainsRune(p.Target, ':')
		pingWait := (p.Count - 1) + p.ICMPTimeoutSec + 1

		sb.WriteString(fmt.Sprintf("  IDX=%d\n", idx))
		sb.WriteString("  TARGET=" + shellSingleQuote(p.Target) + "\n")
		sb.WriteString(fmt.Sprintf("  COUNT=%d\n", p.Count))
		sb.WriteString(fmt.Sprintf("  TIMEOUT_SEC=%d\n", p.ICMPTimeoutSec))
		sb.WriteString(fmt.Sprintf("  PING_WAIT=%d\n", pingWait))
		sb.WriteString(fmt.Sprintf("  BUDGET=%d\n", budget))
		sb.WriteString("  RESOLVE_MS=0\n")
		sb.WriteString("  PING_ADDR=\"$TARGET\"\n")

		if executor == ExecutorRouterCellular {
			if isIP {
				if isV6 {
					sb.WriteString("  if [ \"$HAS_V6\" != \"1\" ]; then printf 'PROBE|%d|fail|address_family_unavailable|0|0||\\n' \"$IDX\"; exit 0; fi\n")
				} else {
					sb.WriteString("  if [ \"$HAS_V4\" != \"1\" ]; then printf 'PROBE|%d|fail|address_family_unavailable|0|0||\\n' \"$IDX\"; exit 0; fi\n")
				}
			} else {
				sb.WriteString("  DNS_BUDGET=$((TIMEOUT_SEC + 2))\n")
				sb.WriteString("  R_OUT=$(printf '%s\\n' \"$LUA_HELPER\" | /usr/bin/timeout \"$DNS_BUDGET\" /usr/bin/lua - resolve \"$DEV\" \"$TARGET\" \"$HAS_V4\" \"$HAS_V6\" \"$DNS_V4\" \"$DNS_V6\" \"$TIMEOUT_SEC\" 2>/dev/null || true)\n")
				sb.WriteString("  R_KIND=$(printf '%s' \"$R_OUT\" | cut -d'|' -f1)\n")
				sb.WriteString("  R_VAL=$(printf '%s' \"$R_OUT\" | cut -d'|' -f2)\n")
				sb.WriteString("  RESOLVE_MS=$(printf '%s' \"$R_OUT\" | cut -d'|' -f3)\n")
				sb.WriteString("  [ -z \"$RESOLVE_MS\" ] && RESOLVE_MS=0\n")
				sb.WriteString("  if [ \"$R_KIND\" != \"OK\" ] || [ -z \"$R_VAL\" ]; then\n")
				sb.WriteString("    [ -z \"$R_VAL\" ] && R_VAL=\"dns\"\n")
				sb.WriteString("    printf 'PROBE|%d|fail|%s|%s|0|100|\\n' \"$IDX\" \"$R_VAL\" \"$RESOLVE_MS\"\n")
				sb.WriteString("    exit 0\n")
				sb.WriteString("  fi\n")
				sb.WriteString("  PING_ADDR=\"$R_VAL\"\n")
			}
			sb.WriteString("  PING_BUDGET=$(( (COUNT - 1) + TIMEOUT_SEC + 2 ))\n")
			sb.WriteString("  case \"$PING_ADDR\" in *:* ) PING_BIN=/bin/ping6 ;; *) PING_BIN=/bin/ping ;; esac\n")
			sb.WriteString("  PING_OUT=$(/usr/bin/timeout \"$PING_BUDGET\" \"$PING_BIN\" -I \"$DEV\" -c \"$COUNT\" -W \"$TIMEOUT_SEC\" -w \"$PING_WAIT\" -q \"$PING_ADDR\" 2>/dev/null || true)\n")
		} else {
			if isV6 {
				sb.WriteString("  PING_BIN=/bin/ping6\n")
			} else {
				sb.WriteString("  PING_BIN=/bin/ping\n")
			}
			sb.WriteString("  PING_OUT=$(/usr/bin/timeout \"$BUDGET\" \"$PING_BIN\" -c \"$COUNT\" -W \"$TIMEOUT_SEC\" -w \"$PING_WAIT\" -q \"$PING_ADDR\" 2>/dev/null || true)\n")
		}
		sb.WriteString("  LOSS=$(printf '%s\\n' \"$PING_OUT\" | awk '/packet loss/{for(i=1;i<=NF;i++){if($i ~ /%$/){gsub(/%/,\"\",$i); print int($i+0); exit}}}')\n")
		sb.WriteString("  AVG=$(printf '%s\\n' \"$PING_OUT\" | awk -F'=' '/round-trip|rtt/{split($2,a,\"/\"); gsub(/[^0-9.]/,\"\",a[2]); if(a[2]!=\"\"){printf \"%d\", a[2]+0.5; exit}}')\n")
		sb.WriteString("  [ -z \"$LOSS\" ] && LOSS=100\n")
		sb.WriteString("  [ -z \"$AVG\" ] && AVG=0\n")
		sb.WriteString("  if [ \"$LOSS\" -ge 100 ]; then\n")
		sb.WriteString("    printf 'PROBE|%d|fail|icmp_loss|0|0|%s|%s\\n' \"$IDX\" \"$LOSS\" \"$PING_ADDR\"\n")
		sb.WriteString("  else\n")
		sb.WriteString("    printf 'PROBE|%d|icmp|ok|%s|0|%s|%s\\n' \"$IDX\" \"$AVG\" \"$LOSS\" \"$PING_ADDR\"\n")
		sb.WriteString("  fi\n")
	}
	sb.WriteString(") &\n")
}

var (
	scriptCacheMu sync.RWMutex
	scriptCache   = make(map[string]cachedProbeScript)
)

type cachedProbeScript struct {
	script      string
	sshDeadline time.Duration
}

// RunMonitorRound executes one batched round via BatchRunner and classifies all probes.
func RunMonitorRound(ctx context.Context, runner BatchRunner, mon Monitor) BatchExecution {
	if runner == nil {
		return BatchExecution{PausedReason: PausedRouterUnreachable, Err: router.ErrNoRouterEndpoint}
	}
	var script string
	var sshDeadline time.Duration
	if mon.ID != "" && mon.UpdatedAt != "" {
		cacheKey := mon.ID + "|" + mon.UpdatedAt
		scriptCacheMu.RLock()
		cached, ok := scriptCache[cacheKey]
		scriptCacheMu.RUnlock()
		if ok {
			script, sshDeadline = cached.script, cached.sshDeadline
		} else {
			script = BuildProbeBatchScript(mon.Config)
			_, sshDeadline = MonitorRoundTimeout(mon.Config)
			scriptCacheMu.Lock()
			if len(scriptCache) > 256 {
				scriptCache = make(map[string]cachedProbeScript)
			}
			scriptCache[cacheKey] = cachedProbeScript{script: script, sshDeadline: sshDeadline}
			scriptCacheMu.Unlock()
		}
	} else {
		script = BuildProbeBatchScript(mon.Config)
		_, sshDeadline = MonitorRoundTimeout(mon.Config)
	}
	res, err := runner.RunProbeBatch(ctx, script, sshDeadline, router.DefaultProbeBatchOutputBytes)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return BatchExecution{Err: err}
		}
		return BatchExecution{PausedReason: PausedRouterUnreachable, Err: err}
	}
	return ParseProbeBatchOutput(mon.Config, string(res.Stdout))
}

// ParseProbeBatchOutput parses META / META_ERR and PROBE lines from a clean router batch stdout.
func ParseProbeBatchOutput(cfg MonitorConfig, stdout string) BatchExecution {
	lines := strings.Split(stdout, "\n")
	var (
		hasMeta    bool
		meta       BatchMetadata
		probeLines = make(map[int][]string, len(cfg.Probes))
	)
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "|")
		switch parts[0] {
		case "META_ERR":
			if cfg.Executor == ExecutorRouterCellular {
				return BatchExecution{
					Meta:         BatchMetadata{PausedHint: PausedTelemetryUnavailable},
					PausedReason: PausedTelemetryUnavailable,
				}
			}
		case "META":
			if len(parts) < 8 {
				continue
			}
			slot, _ := strconv.Atoi(strings.TrimSpace(parts[1]))
			upStr := strings.TrimSpace(parts[2])
			dev := strings.TrimSpace(parts[3])
			v4 := strings.TrimSpace(parts[4])
			v6 := strings.TrimSpace(parts[5])
			dv4 := strings.TrimSpace(parts[6])
			dv6 := strings.TrimSpace(parts[7])
			if cfg.Executor == ExecutorRouterDefault && upStr == "default" {
				if slot != 1 && slot != 2 {
					slot = 0
				}
				meta = BatchMetadata{
					Slot:        slot,
					Up:          true,
					IsDefault:   true,
					TelemetryOK: true,
				}
				hasMeta = true
				continue
			}
			if (slot != 1 && slot != 2) || (upStr != "true" && upStr != "false") {
				continue
			}
			meta = BatchMetadata{
				Slot:        slot,
				Up:          upStr == "true",
				Interface:   dev,
				IPv4:        v4,
				IPv6:        v6,
				DNSv4:       dv4,
				DNSv6:       dv6,
				TelemetryOK: true,
			}
			hasMeta = true

		case "PROBE":
			if len(parts) < 2 {
				continue
			}
			idx, err := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err != nil || idx < 0 || idx >= len(cfg.Probes) {
				continue
			}
			probeLines[idx] = parts
		}
	}

	if !hasMeta {
		if cfg.Executor == ExecutorRouterCellular {
			return BatchExecution{
				Meta:         BatchMetadata{PausedHint: PausedTelemetryUnavailable},
				PausedReason: PausedTelemetryUnavailable,
			}
		}
		meta = BatchMetadata{Up: true, IsDefault: true, TelemetryOK: true}
	}

	if cfg.Executor == ExecutorRouterCellular && (!meta.Up || meta.Interface == "" || (meta.IPv4 == "" && meta.IPv6 == "")) {
		outcomes := make([]BatchProbeOutcome, len(cfg.Probes))
		for i := range cfg.Probes {
			loss := 0
			if cfg.Probes[i].Type == ProbeTypeICMP {
				loss = 100
			}
			outcomes[i] = BatchProbeOutcome{
				Index:   i,
				State:   "fail",
				Reason:  ReasonInterfaceDown,
				LossPct: loss,
			}
		}
		return BatchExecution{Meta: meta, Probes: outcomes}
	}

	outcomes := make([]BatchProbeOutcome, len(cfg.Probes))
	for i, p := range cfg.Probes {
		parts, ok := probeLines[i]
		if !ok {
			loss := 0
			if p.Type == ProbeTypeICMP {
				loss = 100
			}
			outcomes[i] = BatchProbeOutcome{
				Index:   i,
				State:   "fail",
				Reason:  "timeout",
				LossPct: loss,
			}
			continue
		}
		outcomes[i] = classifyProbeLine(i, p, parts)
	}
	return BatchExecution{Meta: meta, Probes: outcomes}
}

func classifyProbeLine(idx int, p ProbeConfig, parts []string) BatchProbeOutcome {
	// PROBE|<idx>|<kind_or_state>|<reason_or_http_code>|<latency_ms>|<http_status>|<loss_pct>|<resolved_ip>
	field := func(i int) string {
		if i < len(parts) {
			return strings.TrimSpace(parts[i])
		}
		return ""
	}
	kind := field(2)
	detail := field(3)
	latMS, _ := strconv.Atoi(field(4))
	httpStatus, _ := strconv.Atoi(field(5))
	lossPct, _ := strconv.Atoi(field(6))
	resolvedIP := field(7)

	out := BatchProbeOutcome{
		Index:      idx,
		LatencyMS:  latMS,
		HTTPStatus: httpStatus,
		LossPct:    lossPct,
		ResolvedIP: resolvedIP,
	}

	switch kind {
	case "fail":
		out.State = "fail"
		if detail == "" {
			detail = "failed"
		}
		out.Reason = detail
		if p.Type == ProbeTypeICMP && out.LossPct == 0 {
			out.LossPct = 100
		}
		return out

	case "http":
		code := httpStatus
		if code == 0 {
			code, _ = strconv.Atoi(detail)
			out.HTTPStatus = code
		}
		matched := false
		for _, exp := range p.ExpectedStatuses {
			if exp == code {
				matched = true
				break
			}
		}
		if !matched {
			out.State = "fail"
			out.Reason = "status_mismatch"
			return out
		}
		if p.MaxLatencyMS > 0 && latMS > p.MaxLatencyMS {
			out.State = "degraded"
			out.Reason = ReasonHighLatency
			return out
		}
		out.State = "pass"
		out.Reason = "ok"
		return out

	case "icmp":
		if lossPct >= 100 {
			out.State = "fail"
			out.Reason = "icmp_loss"
			return out
		}
		if lossPct > p.MaxLossPct {
			out.State = "degraded"
			out.Reason = ReasonPacketLoss
			return out
		}
		if p.MaxLatencyMS > 0 && latMS > p.MaxLatencyMS {
			out.State = "degraded"
			out.Reason = ReasonHighLatency
			return out
		}
		out.State = "pass"
		out.Reason = "ok"
		return out

	case "pass":
		if p.MaxLatencyMS > 0 && latMS > p.MaxLatencyMS {
			out.State = "degraded"
			out.Reason = ReasonHighLatency
			return out
		}
		out.State = "pass"
		out.Reason = "ok"
		return out

	default:
		out.State = "fail"
		out.Reason = "invalid_probe_output"
		return out
	}
}

func shellSingleQuote(s string) string { return common.PosixQuote(s) }
func curlConfigEscape(s string) string { return common.CurlConfigEscape(s) }

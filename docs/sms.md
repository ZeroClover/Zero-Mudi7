# SMS & `EF_MSISDN` Reference

Operational reference for SMS handling and SIM own-number storage on the GL-E5800. Always inspect live service state and SIM parameters on the target device before acting.

## Live Inspection

Verify active modem bus, SMS daemons, and channel health before reading or sending:

```sh
ubus call cellular.modem info '{}'
ps w | grep -iE 'smsd|sms_manager|modem_AT' | grep -v grep
cat /tmp/smstools.cfg
gl_modem -B cpu -U 1 AT "AT+CPMS?"
gl_modem -B cpu -U 2 AT "AT+CPMS?"
```

Standard layout on GL-E5800:
- `sms_manager` proxies AT access on a local port (`/tmp/sms_manager_port`) to avoid contention with `modem_AT`.
- `smsd` (`smstools3`) runs per-slot workers (`GMS1` → `slot=1`, `GMS2` → `slot=2`) under `/tmp/smstools.cfg`, enabling both SIMs to receive and send SMS concurrently under DSDS without disrupting the active data slot.
- `smsd` pulls incoming messages from modem `ME` memory into `/etc/spool/sms/` and invokes `/etc/forward RECEIVED <file>`.

## Reading SMS

Spool directories under `/etc/spool/sms/`:
- `incoming/` — unread incoming messages
- `storage/` — read/archived messages
- `outgoing/`, `checked/` — outbound queue and in-flight locks
- `sent/`, `failed/` — outbound results

Spool files contain RFC-822-style headers (`From`, `From_TOA`, `Sent`, `Received`, `Modem`, `Bus`, `Slot`, `Alphabet`, `Charset`, `Length`), a blank line, and the body.

`incoming/` may also transiently contain internal `smstools3` non-SMS files lacking RFC-822 headers:
- `<modem>-concatenated` (e.g., `GMS1-concatenated`) and `<modem>-concatenated.XXXXXX` while reassembling or purging multipart SMS when `saved` is not set in `/tmp/smstools.cfg` (raw PDU lines, unlinked once combined).
- `*.LOCK` lock files and short-lived 0-byte/partial `<modem>.XXXXXX` files created via `mkstemp` during incoming writes or concatenation cleanup (the dashboard syncer also skips `*.tmp` files).

Decode `UCS2` (`UTF-16BE`) bodies using the built-in `gl_modem` converter (check `which iconv` if an alternative is needed):

```sh
f="/etc/spool/sms/incoming/<file>"
line=$(awk '/^[[:space:]]*$/{print NR; exit}' "$f")
if grep -q "Alphabet: UCS2" "$f"; then
  len=$(awk '/^Length:/{print $2; exit}' "$f")
  tmp=$(mktemp /tmp/sms_read_XXXXXX)
  sed "1,${line}d" "$f" > "$tmp"
  gl_modem -B cpu convert "$tmp" "$len"
  rm -f "$tmp"
else
  sed "1,${line}d" "$f"
fi
```

Web/JSON-RPC methods under `oui-httpd`:
- `modem`: `get_sms_list`, `send_sms`, `set_sms`, `remove_sms`
- `sms-forward`: `get_config`, `set_email`, `set_phone_number` (config at `/etc/config/cellular/sms_forward.json`)

## Sending SMS

Queue outbound messages via `/usr/bin/sendsms`:

```sh
sendsms "+<country_code><number>" cpu <1|2> "<message>" international
```

- Check `which iconv` and inspect `/usr/bin/sendsms` on the target device if encoding issues occur. Without `iconv`, `sendsms` writes `Alphabet: UTF-8` and raw UTF-8 text, and `smsd` automatically converts non-GSM text (including multi-line CJK content) to UCS2.
- Check delivery outcome via `/etc/spool/sms/{checked,sent,failed}` and `logread | grep -iE 'smsd|sms_manager'`.

## Writing SIM Own Number (`EF_MSISDN`, File `6F40`)

Check `gl_modem -B cpu -U <slot> AT "AT+CPBS=?"` first. Where `"ON"` is unavailable, write `EF_MSISDN` via `AT+CRSM` after inspecting the specific SIM card's file geometry and access rules (record length varies across SIM cards):

1. **Inspect `EF_MSISDN` FCP (`6F40` = 28480)**:
   ```sh
   gl_modem -B cpu -U <slot> AT "AT+CRSM=192,28480,0,0,0"
   ```
   Extract record length `L` from tag `82 05 42 21 <len_hi> <len_lo> <num_rec>` and `EF_ARR` record index `<arr_rec>` from tag `8B 03 6F 06 <arr_rec>`.
2. **Verify UPDATE permission in `EF_ARR` (`6F06` = 28422) and Service 21 in `EF_UST` (`6F38` = 28472)**:
   ```sh
   gl_modem -B cpu -U <slot> AT "AT+CRSM=192,28422,0,0,0"
   gl_modem -B cpu -U <slot> AT "AT+CRSM=178,28422,<arr_rec>,4,<arr_len>"
   gl_modem -B cpu -U <slot> AT "AT+CRSM=176,28472,0,0,16"
   ```
   Proceed only when `EF_ARR` allows UPDATE under PIN1 (`800103A406830101...`) or ALWAYS (`8001039000...`).
3. **Encode `L`-byte 3GPP TS 31.102 record**:
   - Bytes `1..(L-14)`: Alpha Identifier (`FF`-padded)
   - Byte `L-13`: Length = `1 + ceil(digits/2)` (hex)
   - Byte `L-12`: TON/NPI (`91` international `+`, `81` national)
   - Bytes `(L-11)..(L-2)` (10 bytes): Swapped-nibble BCD digits (odd length padded with `F` in high nibble of last digit byte), trailing bytes `FF`
   - Bytes `(L-1)..L`: `FFFF` (`CCP2` + `EXT5`)
4. **Write and read back**:
   ```sh
   gl_modem -B cpu -U <slot> AT "AT+CRSM=220,28480,1,4,<L>,\"<HEX>\""
   gl_modem -B cpu -U <slot> AT "AT+CRSM=178,28480,1,4,<L>"
   ```
   Expect `+CRSM: 144,0` (`SW=9000`).
5. **Cache behavior**: `libcm_sim.so` reads `phone_number` via `AT+CNUM`, which the baseband caches at SIM initialization. Direct `AT+CRSM` writes persist to the SIM immediately, while `AT+CNUM` and `cellular.sim info` reflect the change after a SIM re-init (reboot, SIM re-seat, or `AT+CFUN=0` → `AT+CFUN=1`).

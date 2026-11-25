# Patch: SMS Email Forwarding Format

Replaces the email-sending block in `/etc/forward` so forwarded SMS emails use UTF-8 plain text, identify the receiving SIM slot and friendly name, and follow a clean structured layout.

- **Target**: `/etc/forward` (mode `0755`)
- **Artifact**: [`etc-forward.patch`](etc-forward.patch)
- **Checksums**: [`checksums.sha256`](checksums.sha256)
- **Verification policy**: Follow [`docs/patches.md`](../../docs/patches.md) before applying.

## Rationale & Target Contract

Stock `/etc/forward` fails in four ways:
1. **Broken multi-line rendering & unsafe escaping**: Sends `Content-Type: text/html;charset=UTF-8` with unescaped plain text via `echo -e`, causing mail clients to collapse `\n` into spaces, risk misparsing `<...>` as HTML, and interpret backslashes in SMS bodies.
2. **Missing SIM identity**: Subject does not distinguish SIM 1 vs SIM 2 or show the configured SIM friendly name.
3. **Truncated or unprefixed senders**: `cut -d " " -f2` truncates alphanumeric sender IDs containing spaces and omits `+` on international numeric senders.
4. **Ambiguous two-digit year**: `smstools3` records `Received:` as `YY-MM-DD HH:MM:SS`.

Required behavior after patching:
- **Headers**: `From:`, `To:`, `Subject:`, `Content-Type: text/plain; charset=UTF-8`, emitted via `printf` (no backslash expansion on the SMS body).
- **Subject**: `<Device Name> [SIM <Slot> - <SIM Name>] SMS Received`, where `<Device Name>` is the configured email subject prefix (`$SUBJECT`) and `<SIM Name>` comes from `ubus call cellular.sim status`. Fall back to `[SIM <Slot>]` if unnamed, or omit the tag if `$Slot` is empty.
- **Body**:
  ```text
  From: <Sender>
  Time: <YYYY-MM-DD HH:MM:SS>
  ---

  <Message>
  ```
  Use `---` as the separator (no `Context:` label; never use `-- `, which mail clients treat as a signature delimiter).
- **Sender rule**: Read the full `From:` header value. Prepend `+` **only** when `From_TOA` contains `international` and the value does not already start with `+`. This preserves alphanumeric and verified short-code sender IDs (such as Hong Kong OFCA `#`-prefixed senders) intact.
- **Timestamp rule**: Expand `YY-MM-DD HH:MM:SS` from `Received:` to `20YY-MM-DD HH:MM:SS`; fall back to current system time if absent.

## Pre-flight Check

```sh
ssh <host> 'sha256sum /rom/etc/forward /etc/forward'
```

Compare against [`checksums.sha256`](checksums.sha256). Stop and adapt manually if `/rom/etc/forward` does not match the recorded baseline.

## Apply

```sh
mkdir -p _tmpwork
ssh <host> 'cat /rom/etc/forward' > _tmpwork/forward.orig
shasum -a 256 _tmpwork/forward.orig

cp _tmpwork/forward.orig _tmpwork/forward.patched
patch -u _tmpwork/forward.patched patches/sms-email-forward-format/etc-forward.patch
shasum -a 256 _tmpwork/forward.patched

ssh <host> 'cat > /tmp/forward.new && sh -n /tmp/forward.new && mv /tmp/forward.new /etc/forward && chmod 0755 /etc/forward' < _tmpwork/forward.patched
```

## Dry-Run Verification

Stub `ssmtp` and `sendsms` to inspect the generated MIME message without sending email or SMS:

```sh
ssh <host> 'sh -s' <<'EOF'
SMS_FILE=$(ls -1t /etc/spool/sms/storage/* /etc/spool/sms/incoming/* 2>/dev/null | head -n 1)
[ -n "$SMS_FILE" ] || { echo "No sample SMS found"; exit 0; }
STUBDIR=$(mktemp -d /tmp/stub_fwd_XXXXXX)
printf '#!/bin/sh\ncat\n' > "$STUBDIR/ssmtp"
printf '#!/bin/sh\necho "[stub sendsms skipped]" >&2\n' > "$STUBDIR/sendsms"
chmod +x "$STUBDIR/ssmtp" "$STUBDIR/sendsms"
PATH="$STUBDIR:$PATH" /etc/forward RECEIVED "$SMS_FILE" | awk 'NR<=2 && /^(From|To):/{print $1 " <redacted>"; next} {print}'
rm -rf "$STUBDIR"
EOF
```

## Adaptation Notes

When adapting to a different `/rom/etc/forward` baseline:
- Verify `ubus call cellular.sim status '{"bus":"cpu"}'` still exposes `.sims[].slot` and `.sims[].name`.
- Verify variable names (`$SENDER`, `$MAIL`, `$SUBJECT`, `$Bus`, `$Slot`, `$SMS_MESSAGE`) and mail transport (`ssmtp`).
- Preserve the full target contract above.

## Rollback

```sh
ssh <host> 'cp -p /rom/etc/forward /etc/forward'
```

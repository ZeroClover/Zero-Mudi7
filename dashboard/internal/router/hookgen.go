package router

import (
	"fmt"
	"strings"
)

const (
	HookTag = "# mudi7-dashboard-hook"

	// Known GL.iNet GL-E5800 4.10.4 checksums from patches/sms-email-forward-format/checksums.sha256.
	KnownStockForwardSHA256   = "da84e7d2d1a4a4589952bb2ad038a13204607adcfe60afed6a4d82f636d8a17f"
	KnownPatchedForwardSHA256 = "24ce602aadeebcb7f14634845bb7addd21e8d0b654f499d375c2d76f6b84d64e"
)

// HookArtifacts contains the optional detached POSIX sh router hook script and operator-run
// SHA256-checked install and surgical rollback commands.
type HookArtifacts struct {
	HookScript       string `json:"hook_script"`
	InstallCommand   string `json:"install_command"`
	RollbackCommand  string `json:"rollback_command"`
}

// GenerateHookArtifacts builds the POSIX sh /etc/mudi7-dashboard-hook.sh script and surgical
// /etc/forward install/rollback commands for the provided ordered callback URLs.
func GenerateHookArtifacts(urls []string, bearerToken string) HookArtifacts {
	var cleanURLs []string
	for _, u := range urls {
		u = strings.TrimSpace(u)
		if u != "" {
			cleanURLs = append(cleanURLs, u)
		}
	}

	var urlList strings.Builder
	for _, u := range cleanURLs {
		urlList.WriteString(" \\\n  ")
		urlList.WriteString(posixSingleQuote(u))
	}

	loopBlock := "exit 0\n"
	if len(cleanURLs) > 0 {
		loopBlock = fmt.Sprintf(`for u in%s
do
  [ -n "$u" ] || continue
  /usr/bin/curl -fsS --connect-timeout 2 --max-time 4 \
    -X POST \
    -H "Authorization: Bearer $TOKEN" \
    "$u" >/dev/null 2>&1 && exit 0
done
exit 0
`, urlList.String())
	}

	hookScript := fmt.Sprintf(`#!/bin/sh
# Optional Mudi 7 Dashboard inbound SMS wakeup hook (detached, non-blocking).
TOKEN=%s
%s`, posixSingleQuote(bearerToken), loopBlock)

	hookLine := fmt.Sprintf(`if [ "$1" = "RECEIVED" ]; then /etc/mudi7-dashboard-hook.sh </dev/null >/dev/null 2>&1 & fi %s`, HookTag)

	installCmd := fmt.Sprintf(`sh -s <<'EOF'
set -eu
if [ ! -f /etc/forward ]; then
  echo "ABORT: /etc/forward not found." >&2
  exit 1
fi
echo "=== Pre-flight /etc/forward checksums ==="
ROM_SHA=""
if [ -f /rom/etc/forward ]; then
  ROM_SHA=$(sha256sum /rom/etc/forward | awk '{print $1}')
fi
CUR_SHA=$(sha256sum /etc/forward | awk '{print $1}')
echo "${ROM_SHA:-missing}  /rom/etc/forward"
echo "$CUR_SHA  /etc/forward"

EXPECT_STOCK='%s'
EXPECT_PATCHED='%s'
if [ "$ROM_SHA" != "$EXPECT_STOCK" ] && [ "${FORCE_HOOK_INSTALL:-0}" != "1" ]; then
  echo "ABORT: /rom/etc/forward SHA256 mismatch (got ${ROM_SHA:-missing}, expected $EXPECT_STOCK for GL-E5800 4.10.4; inspect firmware changes or set FORCE_HOOK_INSTALL=1)." >&2
  exit 1
fi
if grep -Fq '%s' /etc/forward; then
  if [ ! -f /etc/forward.pre-mudi-dashboard ]; then
    if [ "${FORCE_HOOK_INSTALL:-0}" != "1" ]; then
      echo "ABORT: /etc/forward already has %s but /etc/forward.pre-mudi-dashboard backup is missing (set FORCE_HOOK_INSTALL=1 to proceed anyway)." >&2
      exit 1
    fi
  else
    TMP_CHK=$(mktemp /tmp/forward.check.XXXXXX)
    BAK_SHA=$(sha256sum /etc/forward.pre-mudi-dashboard | awk '{print $1}')
    grep -Fv '%s' /etc/forward > "$TMP_CHK"
    CHK_SHA=$(sha256sum "$TMP_CHK" | awk '{print $1}')
    if [ "$CHK_SHA" != "$BAK_SHA" ]; then
      sed '${/^$/d;}' "$TMP_CHK" > "${TMP_CHK}.trim"
      TRIM_CHK_SHA=$(sha256sum "${TMP_CHK}.trim" | awk '{print $1}')
      if [ "$TRIM_CHK_SHA" = "$BAK_SHA" ]; then
        mv "${TMP_CHK}.trim" "$TMP_CHK"
        CHK_SHA="$TRIM_CHK_SHA"
      else
        rm -f "${TMP_CHK}.trim"
      fi
    fi
    rm -f "$TMP_CHK"
    if [ "$CHK_SHA" != "$BAK_SHA" ] && [ "${FORCE_HOOK_INSTALL:-0}" != "1" ]; then
      echo "ABORT: /etc/forward has independent edits outside %s (stripped SHA $CHK_SHA != backup $BAK_SHA; inspect changes or set FORCE_HOOK_INSTALL=1)." >&2
      exit 1
    fi
    if [ "$BAK_SHA" != "$EXPECT_STOCK" ] && [ "$BAK_SHA" != "$EXPECT_PATCHED" ] && [ "${FORCE_HOOK_INSTALL:-0}" != "1" ]; then
      echo "ABORT: /etc/forward.pre-mudi-dashboard SHA256 ($BAK_SHA) matches neither stock ($EXPECT_STOCK) nor sms-email-forward-format ($EXPECT_PATCHED)." >&2
      exit 1
    fi
  fi
else
  if [ "$CUR_SHA" != "$EXPECT_STOCK" ] && [ "$CUR_SHA" != "$EXPECT_PATCHED" ] && [ "${FORCE_HOOK_INSTALL:-0}" != "1" ]; then
    echo "ABORT: /etc/forward SHA256 ($CUR_SHA) matches neither stock ($EXPECT_STOCK) nor sms-email-forward-format ($EXPECT_PATCHED); inspect custom edits or set FORCE_HOOK_INSTALL=1." >&2
    exit 1
  fi
fi

if grep -Eq '^[[:space:]]*exit([[:space:]]|$)' /etc/forward; then
  echo "WARNING: /etc/forward contains an 'exit' statement; verify RECEIVED events reach EOF before appending hook (set FORCE_HOOK_INSTALL=1 to proceed anyway)." >&2
  if [ "${FORCE_HOOK_INSTALL:-0}" != "1" ]; then
    exit 1
  fi
fi

if [ ! -f /etc/forward.pre-mudi-dashboard ]; then
  if grep -Fq '%s' /etc/forward; then
    grep -Fv '%s' /etc/forward | sed '${/^$/d;}' > /etc/forward.pre-mudi-dashboard
    chmod 0755 /etc/forward.pre-mudi-dashboard
  else
    cp -p /etc/forward /etc/forward.pre-mudi-dashboard
  fi
fi

umask 077
cat <<'HOOK_EOF' >/etc/mudi7-dashboard-hook.sh
%sHOOK_EOF
chmod 0700 /etc/mudi7-dashboard-hook.sh

if ! grep -Fq '%s' /etc/forward; then
  printf '\n%s\n' >> /etc/forward
fi
chmod 0755 /etc/forward
echo "Installed /etc/mudi7-dashboard-hook.sh and tagged /etc/forward."
EOF`, KnownStockForwardSHA256, KnownPatchedForwardSHA256, HookTag, HookTag, HookTag, HookTag, HookTag, HookTag, hookScript, HookTag, hookLine)

	rollbackCmd := fmt.Sprintf(`sh -s <<'EOF'
set -eu
TMP_FWD=$(mktemp /tmp/forward.rollback.XXXXXX)
trap 'rm -f "$TMP_FWD"' EXIT
grep -Fv '%s' /etc/forward > "$TMP_FWD"

# Trim trailing blank line added by installer if backup differs by a trailing newline
if [ -f /etc/forward.pre-mudi-dashboard ]; then
  EXPECT_SHA=$(sha256sum /etc/forward.pre-mudi-dashboard | awk '{print $1}')
  CUR_SHA=$(sha256sum "$TMP_FWD" | awk '{print $1}')
  if [ "$EXPECT_SHA" != "$CUR_SHA" ]; then
    # Also try stripping a single trailing blank line added before the hook line
    sed '${/^$/d;}' "$TMP_FWD" > "${TMP_FWD}.trim"
    TRIM_SHA=$(sha256sum "${TMP_FWD}.trim" | awk '{print $1}')
    if [ "$EXPECT_SHA" = "$TRIM_SHA" ]; then
      mv "${TMP_FWD}.trim" "$TMP_FWD"
    else
      rm -f "${TMP_FWD}.trim"
      echo "ABORT: /etc/forward was modified outside mudi7-dashboard-hook (SHA mismatch: expected $EXPECT_SHA, got $CUR_SHA)." >&2
      exit 1
    fi
  fi
fi

chmod 0755 "$TMP_FWD"
mv "$TMP_FWD" /etc/forward
rm -f /etc/mudi7-dashboard-hook.sh /etc/forward.pre-mudi-dashboard
echo "Surgically rolled back # mudi7-dashboard-hook from /etc/forward."
EOF`, HookTag)

	return HookArtifacts{
		HookScript:      hookScript,
		InstallCommand:  installCmd,
		RollbackCommand: rollbackCmd,
	}
}

func posixSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

# Patch Policy & Registry

Each patch is isolated under `patches/<patch-name>/` with its own rationale, target checksums, patch artifact, and apply/rollback instructions. Load only the patch directory needed for the task.

## Mandatory Pre-flight Verification Gate

Before applying any patch to a device, inspect its live firmware and compare both `/rom` originals and active overlay files against that patch's `checksums.sha256`:

```sh
ssh <host> 'uname -n; cat /etc/glversion 2>/dev/null || echo unknown; grep -E "DISTRIB_(RELEASE|REVISION|TARGET)=" /etc/openwrt_release 2>/dev/null || true'
```

| Live comparison result | Required action |
| --- | --- |
| Active file matches `patched:` hash | Already applied; skip. |
| Both `/rom` and active file match `baseline:` hash | Exact match; confirm with user, then apply. |
| `/rom` matches `baseline:`, active file differs | Existing local edits present; diff `/rom` vs active file and confirm before overwriting. |
| `/rom` differs from `baseline:` | **STOP.** Do not force-apply (`patch -f` or blind `sed`). Inspect the live file against the patch's rationale and adaptation notes, report differences to the user, and adapt manually only after confirmation. |

## Patch Registry

| Patch directory | Target path on router |
| --- | --- |
| [`patches/sms-email-forward-format/`](../patches/sms-email-forward-format/README.md) | `/etc/forward` |
| [`patches/webui-sms-detail-newlines/`](../patches/webui-sms-detail-newlines/README.md) | `/www/views/gl-sdk4-ui-sms.common.js.gz` |

## Shared Constraints

- Overlay edits persist across reboots but are overwritten by firmware upgrades; re-run the pre-flight gate after every upgrade.
- Stock files remain in read-only `/rom` for rollback.
- Check whether `patch` exists on the target router (`which patch`); if absent, apply unified diffs on the control host, verify the SHA256 locally, and upload atomically.

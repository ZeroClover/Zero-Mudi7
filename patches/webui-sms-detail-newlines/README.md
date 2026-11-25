# Patch: WebUI SMS Detail Newlines

Fixes the WebUI SMS detail modal so multi-line SMS bodies preserve line breaks and blank lines without unwanted first-line indentation.

- **Target**: `/www/views/gl-sdk4-ui-sms.common.js.gz` (mode `0644`)
- **Artifact**: [`gl-sdk4-ui-sms.common.js.sed`](gl-sdk4-ui-sms.common.js.sed) (uses a targeted `sed` script instead of a ~200 KB single-line unified diff against the minified bundle)
- **Checksums**: [`checksums.sha256`](checksums.sha256)
- **Verification policy**: Follow [`docs/patches.md`](../../docs/patches.md) before applying.

## Rationale & Target Contract

Backend decoding (`libcm_sms.so`) and frontend JS preserve `\n` intact in `currentSms.body`, but the WebUI SMS detail modal collapses multi-line messages into a single indented line because:
1. `.sms-body-content` omits `white-space: pre-wrap` (and `word-break: break-word`), causing default `white-space: normal` newline folding, and applies `text-indent: 2em`.
2. The Vue render function wraps `currentSms.body` in literal spaces (`" " + currentSms.body + " "`), which become visible leading whitespace once `pre-wrap` is enabled.

Required behavior after patching:
- `.sms-body-content` uses `white-space: pre-wrap; word-break: break-word` with no `text-indent`.
- The detail modal renders `currentSms.body` without extra leading/trailing literal spaces.
- The SMS list view remains single-line truncated (`single-line-ellipsis`).

## Pre-flight Check

```sh
ssh <host> 'sh -s' <<'EOF'
sha256sum /rom/www/views/gl-sdk4-ui-sms.common.js.gz /www/views/gl-sdk4-ui-sms.common.js.gz
zcat /rom/www/views/gl-sdk4-ui-sms.common.js.gz | sha256sum | sed 's/-$/rom:gl-sdk4-ui-sms.common.js/'
zcat /www/views/gl-sdk4-ui-sms.common.js.gz | sha256sum | sed 's/-$/active:gl-sdk4-ui-sms.common.js/'
EOF
```

Compare against [`checksums.sha256`](checksums.sha256). Stop and adapt manually if `/rom` hashes do not match the recorded baseline.

## Apply

```sh
mkdir -p _tmpwork
ssh <host> 'zcat /rom/www/views/gl-sdk4-ui-sms.common.js.gz' > _tmpwork/sms.orig.js
shasum -a 256 _tmpwork/sms.orig.js

sed -f patches/webui-sms-detail-newlines/gl-sdk4-ui-sms.common.js.sed _tmpwork/sms.orig.js > _tmpwork/sms.patched.js
shasum -a 256 _tmpwork/sms.patched.js

gzip -9 -c _tmpwork/sms.patched.js > _tmpwork/gl-sdk4-ui-sms.common.js.gz
gzip -t _tmpwork/gl-sdk4-ui-sms.common.js.gz
ssh <host> 'cat > /tmp/sms.js.gz && gzip -t /tmp/sms.js.gz && mv /tmp/sms.js.gz /www/views/gl-sdk4-ui-sms.common.js.gz && chmod 0644 /www/views/gl-sdk4-ui-sms.common.js.gz' < _tmpwork/gl-sdk4-ui-sms.common.js.gz
```

## Verification

1. Confirm both patched snippets in the installed bundle:
   ```sh
   ssh <host> 'zcat /www/views/gl-sdk4-ui-sms.common.js.gz | awk "{s=\$0;i=1;while((p=index(substr(s,i),\"sms-body-content\"))>0){pos=i+p-1;print substr(s,pos>30?pos-30:1,220);i=pos+16}}"'
   ```
2. Hard-refresh the WebUI (`Cmd+Shift+R` / `Ctrl+Shift+R`) and inspect a multi-line SMS in the detail modal.

## Adaptation Notes

When adapting to a different firmware bundle:
- Inspect the decompressed `/rom/www/views/gl-sdk4-ui-sms.common.js.gz` around `sms-body-content`.
- If upstream already sets `white-space: pre-wrap`, skip this patch.
- Otherwise note the updated Vue scoped attribute hash (`data-v-*`) and render call, ensure each replacement matches once, and confirm with the user before applying.

## Rollback

```sh
ssh <host> 'cp -p /rom/www/views/gl-sdk4-ui-sms.common.js.gz /www/views/gl-sdk4-ui-sms.common.js.gz'
```

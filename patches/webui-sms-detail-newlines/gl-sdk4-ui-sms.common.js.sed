# Patch for uncompressed /www/views/gl-sdk4-ui-sms.common.js (GL.iNet 4.10.4 / OpenWrt 23.05.4)
# 1. Preserve newlines and line wraps in SMS detail dialog; remove 2em first-line indent.
s/sms-body-content\[data-v-954222cc\]{padding:0 10px;height:200px;overflow-y:auto;overflow-y:overlay;font-weight:700;font-size:14px;line-height:1.8;text-indent:2em}/sms-body-content[data-v-954222cc]{padding:0 10px;height:200px;overflow-y:auto;overflow-y:overlay;font-weight:700;font-size:14px;line-height:1.8;white-space:pre-wrap;word-break:break-word}/
# 2. Strip extra leading/trailing literal spaces in Vue template that become visible under pre-wrap.
s/t("div",{staticClass:"sms-body-content"},\[e\._v(" "+e\._s(e\.currentSms\.body)+" ")\])/t("div",{staticClass:"sms-body-content"},[e._v(e._s(e.currentSms.body))])/

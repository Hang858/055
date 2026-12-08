#!/usr/bin/env bash
source "$(dirname "$0")/lib-gw.sh"
gw_init "TLS-1-16" "SM2与END-1024混合密钥交换"

grp=SM2END1024
gw_serve "srv-$grp" "[\"$grp\"]" sm2-mldsa-87 87
capture_start "tls-1-16-$grp" "$GW_PORT"

n=1
run_sh "$n" "probe $grp" "$(gw_probe_cmd "$grp" sm2-mldsa-87 87)"
expect_text "$n" "协商 $grp" "negotiated_kex=$grp"
expect_text "$n" "证书校验通过" "certificate_verified=true"
n=$((n+1))

capture_stop; server_stop
run_sh "$n" "解析 $grp 抓包" "python3 tools/tls_hello_check.py '$CASE_DIR/captures/tls-1-16-$grp.pcap' --expect $grp"
expect_text "$n" "CH key_share 长度 1092" "1092"
n=$((n+1))
run_sh "$n" "核对 SH key_share 长度 961" "python3 tools/tls_hello_check.py '$CASE_DIR/captures/tls-1-16-$grp.pcap' --expect $grp | grep 961"
expect_text "$n" "SH key_share 长度 961" "961"

finish_case

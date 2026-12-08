#!/usr/bin/env bash
# TLS-1-14 SLH-DSA 证书认证 TLS 握手测试（一键运行）
#
# 对应《国产商用密码与抗量子密码混合的协议源码库测试大纲》附录 B.1.9：
#   在 CertificateVerify 中使用 SLH-DSA-SHA2-128s 完成双向认证；
#   检查私有关联码点 0xfe10、签名长度 7856 B，缺少 SLH-DSA 私钥时握手失败。
#
# 运行：bash "补充测试/TLS-1-14 SLH-DSA证书认证/run.sh"
set -uo pipefail

CASE_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
CASE_SCRIPT=$(readlink -f "${BASH_SOURCE[0]}")
source "$CASE_DIR/../lib.sh"

supp_reenter_netns "$@"
supp_init "TLS-1-14" "SLH-DSA 证书认证 TLS 握手测试"

BIN=$WORK/bin
SERVER=$BIN/server
CLIENT=$BIN/client
PQKEY=$BIN/pqkey
PQCERT=$BIN/pqcertlab
MATRIX_OUT=$WORK/tls-matrix
mkdir -p "$BIN"

step "构建补丁工具链下的 TLS 服务端/客户端"
if (cd "$ROOT/packaging/tls-source/kemtls/cloudflare_server" &&
    GOROOT="$GOROOT_KEMTLS" CGO_ENABLED=1 "$GO_KEMTLS" build -o "$SERVER" .) \
    >"$LOG_DIR/build-server.log" 2>&1; then
    pass "服务端编译成功"
else
    fail "服务端编译失败，见 logs/build-server.log"
fi
if (cd "$ROOT/packaging/tls-source/kemtls/cloudflare_client" &&
    GOROOT="$GOROOT_KEMTLS" CGO_ENABLED=1 "$GO_KEMTLS" build -o "$CLIENT" .) \
    >"$LOG_DIR/build-client.log" 2>&1; then
    pass "客户端编译成功"
else
    fail "客户端编译失败，见 logs/build-client.log"
fi

step "构建证书生成工具 pqkey / pqcertlab"
if (cd "$ROOT/pqsig" &&
    "$GO_KEMTLS" build -o "$PQKEY" ./cmd/pqkey &&
    "$GO_KEMTLS" build -o "$PQCERT" ./cmd/pqcertlab) \
    >"$LOG_DIR/build-tools.log" 2>&1; then
    pass "pqkey / pqcertlab 编译成功"
else
    fail "pqkey / pqcertlab 编译失败，见 logs/build-tools.log"
fi
require_exec "$SERVER"
require_exec "$CLIENT"
require_exec "$PQKEY"
require_exec "$PQCERT"

step "运行 TLS 握手矩阵（Dilithium2/3/5 + SLH-DSA 六档参数集）"
rm -rf "$MATRIX_OUT"
if SLH_SERVER="$SERVER" SLH_CLIENT="$CLIENT" PQKEY="$PQKEY" PQCert="$PQCERT" \
    SLH_MATRIX_OUT="$MATRIX_OUT" bash "$ROOT/pqsig/run-tls-matrix.sh" \
    >"$LOG_DIR/matrix.log" 2>&1; then
    pass "握手矩阵执行完成"
else
    fail "握手矩阵执行失败，见 logs/matrix.log"
fi
check_grep "矩阵 10 项全部通过" "$LOG_DIR/matrix.log" "passed=10 failed=0"
check_grep "SLH-DSA-SHA2-128s 握手通过" "$LOG_DIR/matrix.log" "PASS: TLS handshake SLH-DSA-SHA2-128s"
check_grep "缺失 SLH-DSA 私钥负向用例通过" "$LOG_DIR/matrix.log" "PASS: missing SLH-DSA key fails"

step "核对 SLH-DSA-SHA2-128s 的 CertificateVerify 参数"
SLH_SRV=$MATRIX_OUT/SLH-DSA-SHA2-128s/server.log
SLH_CLI=$MATRIX_OUT/SLH-DSA-SHA2-128s/client.log
mkdir -p "$RES_DIR/tls-matrix"
cp -f "$SLH_SRV" "$RES_DIR/tls-matrix/SLH-DSA-SHA2-128s.server.log" 2>/dev/null || true
cp -f "$SLH_CLI" "$RES_DIR/tls-matrix/SLH-DSA-SHA2-128s.client.log" 2>/dev/null || true
cp -f "$MATRIX_OUT/negative/server.log" "$RES_DIR/tls-matrix/negative.server.log" 2>/dev/null || true
cp -f "$MATRIX_OUT/negative/client.log" "$RES_DIR/tls-matrix/negative.client.log" 2>/dev/null || true
check_grep "服务端 CertificateVerify 使用 0xfe10" "$SLH_SRV" \
    "PQ server CertificateVerify scheme=0xfe10" "siglen=7856"
check_grep "客户端验证服务端 SLH-DSA 签名" "$SLH_CLI" \
    "client CertificateVerify alg=0xfe10" "TLS handshake OK"
check_grep "负向日志出现 SLH-DSA 私钥读取失败" "$RES_DIR/tls-matrix/negative.server.log" \
    "SLH-DSA sign failed"
check_grep "证书链验证通过" "$SLH_CLI" "VerifiedChains length: 1"

step "测量单次 SLH-DSA-SHA2-128s 握手耗时"
pkill -f "$SERVER" 2>/dev/null || true
wait_port_free 8443 || true
sleep 0.5
SRV_DIR=$MATRIX_OUT/SLH-DSA-SHA2-128s/server
CLI_DIR=$MATRIX_OUT/SLH-DSA-SHA2-128s/client
( cd "$SRV_DIR" && exec env KEMTLS_SIG_ALG=SLH-DSA-SHA2-128s \
    KEMTLS_SIG_KEY="$MATRIX_OUT/SLH-DSA-SHA2-128s/sig.priv" \
    "$SERVER" >"$LOG_DIR/timing.server.log" 2>&1 ) &
SRV_PID=$!
UP=0
for _ in $(seq 1 100); do
    ss -ltn 2>/dev/null | grep -q ':8443 ' && { UP=1; break; }
    sleep 0.1
done
if [ "$UP" = 1 ]; then
    if ( cd "$CLI_DIR" && KEMTLS_CONNECTIONS=1 KEMTLS_SIG_ALG=SLH-DSA-SHA2-128s \
        KEMTLS_SIG_KEY="$MATRIX_OUT/SLH-DSA-SHA2-128s/client-sig.priv" \
        timeout 60 "$CLIENT" >"$LOG_DIR/timing.client.log" 2>&1 ); then
        pass "单次握手完成"
    else
        fail "单次握手失败，见 logs/timing.client.log"
    fi
else
    fail "测量服务端未能监听 8443，见 logs/timing.server.log"
fi
kill "$SRV_PID" 2>/dev/null || true
wait "$SRV_PID" 2>/dev/null || true

TIMING=$(grep -a "平均耗时" "$LOG_DIR/timing.client.log" | head -1 | sed 's/.*平均耗时: *//')
if [ -n "${TIMING:-}" ]; then
    pass "握手耗时已记录：$TIMING"
    metric "slh_dsa_128s_handshake_avg=$TIMING"
else
    skip "未从客户端日志解析到平均耗时"
fi
cp -f "$LOG_DIR/timing.client.log" "$RES_DIR/timing.client.log" 2>/dev/null || true

step "证书与签名参数"
metric "slh_dsa_128s_siglen=7856B"
metric "slh_dsa_128s_scheme=0xfe10"
metric "slh_dsa_128s_oid=2.16.840.1.101.3.4.3.20"

supp_finish

#!/usr/bin/env bash
# TLS-1-15 X25519 + END-1024 混合密钥交换（一键运行）
#
# 对应《国产商用密码与抗量子密码混合的协议源码库测试大纲》附录 B.1.10：
#   X25519 作为经典分量、END-1024 作为抗量子 KEM 分量，覆盖
#   Sig-Sig / KEM-KEM / Sig-KEM / KEM-Sig 四种认证组合；
#   检查 KEMEncapsulation 长度 832 B、KEM 认证侧不发送 CertificateVerify、
#   错误 KEM 私钥导致握手失败，并从抓包确认经典 key_share 为 X25519。
#
# 运行：bash "补充测试/TLS-1-15 X25519与END-1024混合密钥交换/run.sh"
set -uo pipefail

CASE_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
CASE_SCRIPT=$(readlink -f "${BASH_SOURCE[0]}")
source "$CASE_DIR/../lib.sh"

supp_reenter_netns "$@"
supp_init "TLS-1-15" "X25519 + END-1024 混合密钥交换与 KEM 证书认证测试"

BIN=$WORK/bin
CERTS=$WORK/certs
SRV_DIR=$WORK/server
CLI_DIR=$WORK/client
SERVER=$BIN/server
CLIENT=$BIN/client
PQKEY=$BIN/pqkey
PQCERT=$BIN/pqcertlab
PQKEMKEY=$BIN/pqkemkey
mkdir -p "$BIN" "$SRV_DIR/pqcerts" "$CLI_DIR/pqcerts"

step "安装 END-1024 到补丁版 GOROOT（crypto/pq C 注册表）"
if [ -x "$GO_KEMTLS" ] && [ -f "$GOROOT_KEMTLS/src/crypto/pq/pq_registry.c" ]; then
    if bash "$ROOT/packaging/tls-source/enable-end1024.sh" "$GOROOT_KEMTLS" \
        >"$LOG_DIR/install-end1024.log" 2>&1; then
        pass "END-1024 C 源已注册：$(grep -a 'END-1024 installed' "$LOG_DIR/install-end1024.log" | head -1)"
    else
        fail "END-1024 安装失败，见 logs/install-end1024.log"
    fi
else
    fail "缺少补丁版 GOROOT 或 crypto/pq：$GOROOT_KEMTLS"
fi

step "构建 TLS 服务端/客户端（X25519 + END-1024 KEX）"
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

step "构建密钥与证书工具 pqkey / pqcertlab / pqkemkey"
if (cd "$ROOT/pqsig" &&
    "$GO_KEMTLS" build -o "$PQKEY" ./cmd/pqkey &&
    "$GO_KEMTLS" build -o "$PQCERT" ./cmd/pqcertlab) \
    >"$LOG_DIR/build-tools.log" 2>&1; then
    pass "pqkey / pqcertlab 编译成功"
else
    fail "pqkey / pqcertlab 编译失败，见 logs/build-tools.log"
fi
if (cd "$ROOT/pqc" &&
    GOROOT="$GOROOT_KEMTLS" CGO_ENABLED=1 "$GO_KEMTLS" build -o "$PQKEMKEY" ./cmd/pqkemkey) \
    >>"$LOG_DIR/build-tools.log" 2>&1; then
    pass "pqkemkey（END-1024）编译成功"
else
    fail "pqkemkey 编译失败，见 logs/build-tools.log"
fi
require_exec "$SERVER"
require_exec "$CLIENT"
require_exec "$PQKEY"
require_exec "$PQCERT"
require_exec "$PQKEMKEY"

step "生成 END-1024 KEM 密钥与 Dilithium2 证书链"
rm -rf "$CERTS"
mkdir -p "$CERTS"
{
    "$PQKEY" -alg Dilithium2 -out "$CERTS/server-sig"
    "$PQKEY" -alg Dilithium2 -out "$CERTS/client-sig"
    "$PQKEMKEY" -alg END-1024 -out "$CERTS/server-kem"
    "$PQKEMKEY" -alg END-1024 -out "$CERTS/client-kem"
    "$PQCERT" -alg Dilithium2 \
        -pub "$CERTS/server-sig.pub" \
        -client-pub "$CERTS/client-sig.pub" \
        -kem-pub "$CERTS/server-kem.pub" \
        -client-kem-pub "$CERTS/client-kem.pub" \
        -kem-oid 1.3.6.1.4.1.54321.32.1 \
        -out "$CERTS/certs"
} >"$LOG_DIR/gen-certs.log" 2>&1
check "END-1024 证书链生成成功" test -s "$CERTS/certs/server.crt"
check_grep "pqkemkey 报告 END-1024 参数" "$LOG_DIR/gen-certs.log" \
    "END-1024 pub=1027 priv=8195 ct=832 ss=32"

cp -f "$CERTS/certs/root.crt" "$SRV_DIR/pqcerts/root-ca.pem"
cp -f "$CERTS/certs/server.crt" "$SRV_DIR/pqcerts/end-entity.pem"
cp -f "$CERTS/certs/server.key" "$SRV_DIR/pqcerts/end-entity-key.pem"
cp -f "$CERTS/certs/root.crt" "$CLI_DIR/pqcerts/root-ca.pem"
cp -f "$CERTS/certs/client.crt" "$CLI_DIR/pqcerts/end-entity.pem"
cp -f "$CERTS/certs/client.key" "$CLI_DIR/pqcerts/end-entity-key.pem"

# 单个认证组合：run_combo <名称> <ProtocolType> <client_auth> <server_auth> <capture:0|1>
run_combo() {
    local name=$1 pt=$2 cauth=$3 sauth=$4 capture=${5:-0}
    local srv_log=$LOG_DIR/$name.server.log
    local cli_log=$LOG_DIR/$name.client.log
    local capture_log=$LOG_DIR/$name.capture.log
    local pcap=$RES_DIR/tls-1-15-$name.pcap

    wait_port_free 8443 || fail "$name：8443 端口仍被占用"
    ( cd "$SRV_DIR" && exec env \
        GODEBUG=tlsmlkem=0 \
        KEMTLS_PROTOCOL_TYPE="$pt" KEMTLS_PROTOCOL_TYPES="$pt" KEMTLS_MODE_COMPAT=1 \
        KEMTLS_CLIENT_AUTH="$cauth" KEMTLS_SERVER_AUTH="$sauth" \
        KEMTLS_KEX_ALG=END-1024 KEMTLS_KEM_ALG=END-1024 \
        KEMTLS_KEM_KEY="$CERTS/server-kem.priv" \
        KEMTLS_SIG_ALG=Dilithium2 KEMTLS_SIG_KEY="$CERTS/server-sig.priv" \
        "$SERVER" >"$srv_log" 2>&1 ) &
    local srv_pid=$!
    local up=0
    for _ in $(seq 1 100); do
        ss -ltn 2>/dev/null | grep -q ':8443 ' && { up=1; break; }
        sleep 0.1
    done
    [ "$up" = 1 ] || fail "$name：服务端未监听 8443"
    [ "$capture" = 1 ] && supp_capture_start 8443 "$pcap" "$capture_log"
    ( cd "$CLI_DIR" && exec env \
        GODEBUG=tlsmlkem=0 \
        KEMTLS_PROTOCOL_TYPE="$pt" KEMTLS_PROTOCOL_TYPES="$pt" KEMTLS_MODE_COMPAT=1 \
        KEMTLS_CLIENT_AUTH="$cauth" KEMTLS_SERVER_AUTH="$sauth" \
        KEMTLS_CONNECTIONS=1 \
        KEMTLS_KEX_ALG=END-1024 KEMTLS_KEM_ALG=END-1024 \
        KEMTLS_KEM_KEY="$CERTS/client-kem.priv" \
        KEMTLS_SIG_ALG=Dilithium2 KEMTLS_SIG_KEY="$CERTS/client-sig.priv" \
        timeout 30 "$CLIENT" >"$cli_log" 2>&1 )
    local rc=$?
    [ "$capture" = 1 ] && supp_capture_stop
    kill "$srv_pid" 2>/dev/null || true
    wait "$srv_pid" 2>/dev/null || true

    if [ $rc -eq 0 ]; then
        pass "$name：客户端握手成功"
    else
        fail "$name：客户端握手失败（rc=$rc），见 logs/$name.client.log"
    fi
    check_grep "$name：客户端确认服务端身份" "$cli_log" "TLS handshake OK, server verified"

    case $name in
        sig-sig)
            check_grep "sig-sig：服务端发送并校验 CertificateVerify" "$srv_log" \
                "PQ server CertificateVerify" "PQ client CertificateVerify verified"
            check_grep "sig-sig：客户端发送 CertificateVerify" "$cli_log" \
                "PQ client CertificateVerify"
            # Sig-Sig 的 END-1024 KEX 密文随 ServerHello 发送，不使用
            # KEMEncapsulation 消息；握手成功即说明 END 封装/解封装成功。
            metric "sig-sig kex_ciphertext=ServerHello(832B, 未单独打印)"
            ;;
        kem-kem)
            check_grep "kem-kem：服务端收到并发送 KEMEncapsulation 832" "$srv_log" \
                "收到 KEMEncapsulation len=832" "发送 KEMEncapsulation len=832"
            check_grep "kem-kem：客户端发送并收到 KEMEncapsulation 832" "$cli_log" \
                "发送 KEMEncapsulation len=832" "收到 KEMEncapsulation len=832"
            check_grep "kem-kem：AHS 已安装 ss_server=32 ss_client=32" "$srv_log" \
                "AHS 已安装 ss_server=32 ss_client=32"
            check_absent "kem-kem：双方均不发送 CertificateVerify" "$srv_log" \
                "CertificateVerify scheme"
            check_absent "kem-kem：客户端不发送 CertificateVerify" "$cli_log" \
                "CertificateVerify scheme"
            check_grep "kem-kem：服务端跳过 CertificateVerify" "$srv_log" \
                "跳过服务端 CertificateVerify"
            check_grep "kem-kem：客户端跳过 CertificateVerify" "$cli_log" \
                "跳过客户端 CertificateVerify"
            ;;
        sig-kem)
            check_grep "sig-kem：服务端收到 KEMEncapsulation 832" "$srv_log" \
                "收到 KEMEncapsulation len=832"
            check_grep "sig-kem：客户端发送 KEMEncapsulation 832" "$cli_log" \
                "发送 KEMEncapsulation len=832"
            check_grep "sig-kem：AHS ss_server=32" "$srv_log" \
                "AHS 已安装 ss_server=32 ss_client=0"
            check_grep "sig-kem：服务端跳过 CertificateVerify" "$srv_log" \
                "跳过服务端 CertificateVerify"
            check_grep "sig-kem：服务端校验客户端签名" "$srv_log" \
                "PQ client CertificateVerify verified"
            check_absent "sig-kem：服务端不发送证书签名" "$srv_log" \
                "PQ server CertificateVerify"
            check_grep "sig-kem：客户端发送 CertificateVerify" "$cli_log" \
                "PQ client CertificateVerify scheme"
            ;;
        kem-sig)
            check_grep "kem-sig：服务端发送 KEMEncapsulation 832" "$srv_log" \
                "发送 KEMEncapsulation len=832"
            check_grep "kem-sig：客户端收到 KEMEncapsulation 832" "$cli_log" \
                "收到 KEMEncapsulation len=832"
            check_grep "kem-sig：AHS ss_client=32" "$srv_log" \
                "AHS 已安装 ss_server=0 ss_client=32"
            check_grep "kem-sig：服务端发送 CertificateVerify" "$srv_log" \
                "PQ server CertificateVerify scheme"
            check_grep "kem-sig：客户端跳过 CertificateVerify" "$cli_log" \
                "跳过客户端 CertificateVerify"
            check_absent "kem-sig：客户端不发送证书签名" "$cli_log" \
                "PQ client CertificateVerify scheme"
            ;;
    esac

    local timing
    timing=$(grep -a "平均耗时" "$cli_log" | head -1 | sed 's/.*平均耗时: *//')
    [ -n "$timing" ] && metric "$name handshake_avg=$timing"
}

step "运行四种认证组合（X25519 + END-1024）"
run_combo sig-sig 11 10 10 0
run_combo kem-kem 21 20 20 1
run_combo sig-kem 21 10 20 0
run_combo kem-sig 11 20 10 0

step "校验抓包：经典 key_share 为 X25519"
if [ -s "$RES_DIR/tls-1-15-kem-kem.pcap" ]; then
    python3 "$ROOT/tools/tls_hello_check.py" "$RES_DIR/tls-1-15-kem-kem.pcap" \
        --expect X25519 >"$RES_DIR/pcap-check.txt" 2>&1
    check_grep "key_share 协商 X25519（32 B）" "$RES_DIR/pcap-check.txt" \
        "组=0x001d(X25519) 长度=32" "总判定: ✅ 全部通过"
else
    skip "未生成抓包文件（可能无 CAP_NET_RAW 环境）"
fi

step "负向测试：服务端使用错误 KEM 私钥"
wait_port_free 8443 || fail "8443 端口仍被占用"
( cd "$SRV_DIR" && exec env \
    GODEBUG=tlsmlkem=0 \
    KEMTLS_PROTOCOL_TYPE=21 KEMTLS_PROTOCOL_TYPES=21 KEMTLS_MODE_COMPAT=1 \
    KEMTLS_CLIENT_AUTH=20 KEMTLS_SERVER_AUTH=20 \
    KEMTLS_KEX_ALG=END-1024 KEMTLS_KEM_ALG=END-1024 \
    KEMTLS_KEM_KEY="$CERTS/client-kem.priv" \
    "$SERVER" >"$LOG_DIR/negative.server.log" 2>&1 ) &
NEG_PID=$!
for _ in $(seq 1 100); do
    ss -ltn 2>/dev/null | grep -q ':8443 ' && break
    sleep 0.1
done
( cd "$CLI_DIR" && exec env \
    GODEBUG=tlsmlkem=0 \
    KEMTLS_PROTOCOL_TYPE=21 KEMTLS_PROTOCOL_TYPES=21 KEMTLS_MODE_COMPAT=1 \
    KEMTLS_CLIENT_AUTH=20 KEMTLS_SERVER_AUTH=20 KEMTLS_CONNECTIONS=1 \
    KEMTLS_KEX_ALG=END-1024 KEMTLS_KEM_ALG=END-1024 \
    KEMTLS_KEM_KEY="$CERTS/client-kem.priv" \
    timeout 30 "$CLIENT" >"$LOG_DIR/negative.client.log" 2>&1 )
NEG_RC=$?
kill "$NEG_PID" 2>/dev/null || true
wait "$NEG_PID" 2>/dev/null || true
if [ $NEG_RC -ne 0 ] && grep -aqF "bad record MAC" "$LOG_DIR/negative.client.log"; then
    pass "错误 KEM 私钥被拒绝（bad record MAC，无证书签名回退）"
else
    fail "错误 KEM 私钥未被拒绝（rc=$NEG_RC）"
fi
check_absent "负向场景未出现握手成功" "$LOG_DIR/negative.client.log" "TLS handshake OK"
cp -f "$LOG_DIR/negative.client.log" "$RES_DIR/negative.client.log" 2>/dev/null || true

step "结果汇总"
cp -f "$LOG_DIR"/*.log "$RES_DIR/" 2>/dev/null || true
metric "kex=X25519+END-1024"
metric "kem_ciphertext=832B shared_secret=32B"
metric "cert_sig=Dilithium2 kem_oid=1.3.6.1.4.1.54321.32.1"

supp_finish

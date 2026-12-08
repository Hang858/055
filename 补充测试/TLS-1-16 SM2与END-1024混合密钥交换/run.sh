#!/usr/bin/env bash
# TLS-1-16 SM2 + END-1024 混合密钥交换与 KEM 证书认证测试（一键运行）
#
# 对应《国产商用密码与抗量子密码混合的协议源码库测试大纲》附录 B.1.11：
#   以 SM2 + END-1024 作为标准 TLS 1.3 key_share 混合组（私有码点 0xfe3e），
#   检查握手成功、CH/SH key_share 为 1092/961 B、SM2+ML-DSA-87 双签认证、
#   200 次握手时延，以及算法不匹配时拒绝协商。
#
# 运行：bash "补充测试/TLS-1-16 SM2与END-1024混合密钥交换/run.sh"
set -uo pipefail

CASE_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
CASE_SCRIPT=$(readlink -f "${BASH_SOURCE[0]}")
source "$CASE_DIR/../lib.sh"

supp_reenter_netns "$@"
supp_init "TLS-1-16" "SM2 + END-1024 混合密钥交换与 KEM 证书认证测试"

BIN=$WORK/bin
CERT_DIR=$RES_DIR/certs
GATEWAY=$BIN/pqc-gateway
CERTTOOL=$BIN/pqc-certtool
GW_PORT=18443
BACKEND_PORT=19000
mkdir -p "$BIN" "$CERT_DIR" "$RES_DIR/www"
echo "sm2-end-1024 gateway ok" >"$RES_DIR/www/index.html"

step "安装 END-1024 + SM2END1024 到 Go 1.22 补丁工具链"
if bash "$ROOT/packaging/tls-source/enable-go122-end1024.sh" "$GOROOT_GO122" \
    >"$LOG_DIR/install-toolchain.log" 2>&1; then
    pass "Go 1.22 工具链已具备 SM2END1024（crypto/pq + cfkem_end1024）"
else
    fail "工具链安装失败，见 logs/install-toolchain.log"
fi
check_grep "SM2END1024 已写入 cfkem.go" "$GOROOT_GO122/src/crypto/tls/cfkem.go" "SM2END1024"
check_grep "crypto/pq 已注册 END-1024" "$GOROOT_GO122/src/crypto/pq/pq_registry.c" "pq_end1024"

step "构建支持 SM2END1024 的网关（CGO_ENABLED=1）"
if (cd "$ROOT/gateway" &&
    GOROOT="$GOROOT_GO122" CGO_ENABLED=1 "$GO_GO122" build -o "$GATEWAY" .) \
    >"$LOG_DIR/build-gateway.log" 2>&1; then
    pass "pqc-gateway 编译成功"
else
    fail "pqc-gateway 编译失败，见 logs/build-gateway.log"
fi
require_exec "$GATEWAY"

step "构建证书工具"
if (cd "$ROOT/pqcert/configurable" &&
    GOROOT="$GOROOT_KEMTLS" CGO_ENABLED=1 "$GO_KEMTLS" build -o "$CERTTOOL" .) \
    >"$LOG_DIR/build-certtool.log" 2>&1; then
    pass "pqc-certtool 编译成功"
else
    fail "pqc-certtool 编译失败，见 logs/build-certtool.log"
fi

step "生成 SM2 + ML-DSA-87 双签证书"
python3 - "$ROOT/pqcert/configurable/examples/tls-sm2-mldsa87.json" \
    "$RES_DIR/certs.json" "$CERT_DIR" <<'PY'
import json, sys
src, dst, out = sys.argv[1], sys.argv[2], sys.argv[3]
cfg = json.load(open(src, encoding='utf-8'))
cfg['output_dir'] = out
json.dump(cfg, open(dst, 'w', encoding='utf-8'), indent=2, ensure_ascii=False)
print('mode=%s output_dir=%s' % (cfg.get('mode'), out))
PY
rm -rf "$CERT_DIR"
"$CERTTOOL" generate -config "$RES_DIR/certs.json" >"$LOG_DIR/gen-certs.log" 2>&1
check "证书链生成成功" test -s "$CERT_DIR/server.crt"
check "服务端双签私钥存在" test -s "$CERT_DIR/server.pq.key"
check_grep "证书链验签通过" "$LOG_DIR/gen-certs.log" '"verified": true'

step "启动网关并完成一次 SM2END1024 握手"
cat >"$RES_DIR/gateway.json" <<JSON
{
  "listen": "127.0.0.1:$GW_PORT",
  "upstream": "http://127.0.0.1:$BACKEND_PORT",
  "auth": "sm2-mldsa-87",
  "cert": "certs/server.crt",
  "key": "certs/server.key",
  "pq_key": "certs/server.pq.key",
  "root_ca": "certs/root.crt",
  "intermediates": [],
  "server_name": "gateway.factory.local",
  "kex": ["SM2END1024"]
}
JSON
if "$GATEWAY" check -config "$RES_DIR/gateway.json" >"$LOG_DIR/gateway-check.log" 2>&1; then
    pass "网关配置与证书检查通过"
else
    fail "网关配置检查失败，见 logs/gateway-check.log"
fi

wait_port_free "$GW_PORT"
( cd "$RES_DIR" && python3 -m http.server "$BACKEND_PORT" --bind 127.0.0.1 \
    >"$LOG_DIR/backend.log" 2>&1 ) &
BACKEND_PID=$!
( cd "$RES_DIR" && exec "$GATEWAY" serve -config gateway.json >"$LOG_DIR/gateway.log" 2>&1 ) &
GW_PID=$!
UP=0
for _ in $(seq 1 100); do
    ss -ltn 2>/dev/null | grep -q ":$GW_PORT " && { UP=1; break; }
    sleep 0.1
done
[ "$UP" = 1 ] && pass "网关监听 $GW_PORT" || fail "网关未监听"

supp_capture_start "$GW_PORT" "$RES_DIR/tls-1-16-probe.pcap" "$LOG_DIR/probe.capture.log"
if "$GATEWAY" probe -url "https://127.0.0.1:$GW_PORT/" \
    -ca "$CERT_DIR/root.crt" -auth sm2-mldsa-87 -kex SM2END1024 \
    -server-name gateway.factory.local >"$RES_DIR/probe.log" 2>&1; then
    pass "probe 握手与 HTTP 请求成功"
else
    fail "probe 失败，见 results/probe.log"
fi
supp_capture_stop
check_grep "协商密钥交换组为 SM2END1024" "$RES_DIR/probe.log" "negotiated_kex=SM2END1024"
check_grep "双签认证通过" "$RES_DIR/probe.log" "authenticated_signature=sm2-mldsa-87"
check_grep "证书链验证通过" "$RES_DIR/probe.log" "certificate_verified=true"
check_grep "HTTP 200" "$RES_DIR/probe.log" "http_status= 200"

step "抓包校验 CH/SH key_share 长度"
if [ -s "$RES_DIR/tls-1-16-probe.pcap" ]; then
    python3 "$ROOT/tools/tls_hello_check.py" "$RES_DIR/tls-1-16-probe.pcap" \
        --expect SM2END1024 >"$RES_DIR/pcap-probe.txt" 2>&1
    check_grep "CH key_share 1092 B、SH key_share 961 B" "$RES_DIR/pcap-probe.txt" \
        "CH key_share: 组=0xfe3e(SM2END1024) 长度=1092" \
        "SH key_share: 组=0xfe3e(SM2END1024) 长度=961" \
        "总判定: ✅ 全部通过"
else
    skip "未生成 probe 抓包文件"
fi

step "200 次握手时延测量（预热 5 次）"
supp_capture_start "$GW_PORT" "$RES_DIR/tls-1-16-bench.pcap" "$LOG_DIR/bench.capture.log"
if "$GATEWAY" bench -url "https://127.0.0.1:$GW_PORT/" \
    -ca "$CERT_DIR/root.crt" -auth sm2-mldsa-87 -kex SM2END1024 \
    -server-name gateway.factory.local -n 200 -warmup 5 -samples \
    >"$RES_DIR/bench.log" 2>&1; then
    pass "bench 执行完成"
else
    fail "bench 执行失败，见 results/bench.log"
fi
supp_capture_stop
check_grep "200 次握手全部成功" "$RES_DIR/bench.log" "samples=200 success=200 fail=0"
BENCH_LINE=$(grep -a "^avg_ms=" "$RES_DIR/bench.log" | tail -1)
if [ -n "${BENCH_LINE:-}" ]; then
    pass "时延统计：$BENCH_LINE"
    python3 - "$RES_DIR/bench.log" >"$RES_DIR/metrics.json" <<'PY'
import json, re, sys
line = ''
for l in open(sys.argv[1], encoding='utf-8'):
    if l.startswith('avg_ms='):
        line = l.strip()
kv = dict(re.findall(r'([a-z0-9_]+)=([0-9.]+)', line))
json.dump({k: float(v) for k, v in kv.items()}, sys.stdout, indent=2)
print()
PY
    for k in avg_ms median_ms min_ms max_ms p90_ms p95_ms p99_ms; do
        v=$(python3 -c "import json,sys;print(json.load(open('$RES_DIR/metrics.json')).get('$k',''))")
        [ -n "$v" ] && metric "sm2end1024_${k}=$v"
    done
else
    fail "未解析到时延统计"
fi

if [ -s "$RES_DIR/tls-1-16-bench.pcap" ]; then
    python3 "$ROOT/tools/tls_hello_check.py" "$RES_DIR/tls-1-16-bench.pcap" \
        --expect SM2END1024 >"$RES_DIR/pcap-bench.txt" 2>&1
    check_grep "测量抓包全部为 SM2END1024 1092/961" "$RES_DIR/pcap-bench.txt" \
        "总判定: ✅ 全部通过"
fi

step "负向测试：客户端使用不匹配的密钥交换组"
if "$GATEWAY" probe -url "https://127.0.0.1:$GW_PORT/" \
    -ca "$CERT_DIR/root.crt" -auth sm2-mldsa-87 -kex SM2MLKEM1024 \
    -server-name gateway.factory.local >"$RES_DIR/negative.log" 2>&1; then
    fail "不匹配密钥交换组未被拒绝"
else
    pass "不匹配密钥交换组被拒绝"
fi
check_grep "服务端返回 handshake failure" "$RES_DIR/negative.log" "handshake failure"

kill "$GW_PID" "$BACKEND_PID" 2>/dev/null || true
wait "$GW_PID" 2>/dev/null || true
wait "$BACKEND_PID" 2>/dev/null || true
cp -f "$LOG_DIR/gateway.log" "$RES_DIR/gateway.log" 2>/dev/null || true

step "结果汇总"
metric "kex=SM2END1024 (0xfe3e)"
metric "key_share=CH 1092B / SH 961B"
metric "auth=SM2+ML-DSA-87 (0xfea1)"
metric "handshake_samples=200"

supp_finish

#!/usr/bin/env bash
# TLS-1-7 多密钥交换组协商策略验证（本机回环）
#
# 用法：
#   bash tls-test-scripts/local/TLS-1-7.sh          # 系统支持非特权 userns 时
#   sudo bash tls-test-scripts/local/TLS-1-7.sh     # 不支持时用这个
#
# 说明：
#   1. 服务端优先级 X25519,X25519Kyber1024Draft00；
#      客户端优先级 X25519Kyber768Draft00,X25519；
#   2. 客户端首选的 Kyber768 服务端不支持，预期按服务端偏好落到 X25519
#      （中间可能出现 HelloRetryRequest，属正常协商流程）；
#   3. 每条实际执行的命令都会以 "$ ..." 形式打印到终端，便于截图留证；
#   4. 结果保存在 tls-test-scripts/results/local-<时间戳>/TLS-1-7/。
set -uo pipefail

SCRIPT_PATH=$(readlink -f -- "${BASH_SOURCE[0]}")
SCRIPT_DIR=$(cd -- "$(dirname -- "$SCRIPT_PATH")" && pwd)
ROOT=$(cd -- "$SCRIPT_DIR/../.." && pwd)
cd "$ROOT" || exit 1

CASE_ID=TLS-1-7
CASE_NAME="多密钥交换组协商策略验证"
PORT=8080

# 抓包方式：
#   root（sudo bash ...）        -> 直接用 tcpdump
#   普通用户但 unshare 可用      -> 进 user+net namespace，用 pcap_capture.py
#   普通用户且 unshare 不可用    -> 提示用 sudo 运行（不改系统 sysctl）
CAPTURE_KIND=""
if [ "${IN_NETNS:-0}" = 1 ]; then
    CAPTURE_KIND=pcap
elif [ "$(id -u)" -eq 0 ]; then
    CAPTURE_KIND=tcpdump
else
    if command -v unshare >/dev/null 2>&1 && unshare -rn true 2>/dev/null; then
        RUN_DIR=${RUN_DIR:-$ROOT/tls-test-scripts/results/local-$(date +%Y%m%d-%H%M%S)/$CASE_ID}
        mkdir -p "$RUN_DIR"
        export IN_NETNS=1 RUN_DIR
        echo "== 当前用户无 root 抓包权限，进入 user+net namespace 执行 =="
        exec unshare -rn bash -c 'ip link set lo up 2>/dev/null || true; exec bash "$1" "${@:2}"' -- "$SCRIPT_PATH" "$@"
    fi
    cat >&2 <<EOF
当前系统的非特权 user+net namespace 不可用，普通用户无法抓包。
请改用 sudo 运行本脚本：
    sudo bash $SCRIPT_PATH
EOF
    exit 1
fi

RUN_DIR=${RUN_DIR:-$ROOT/tls-test-scripts/results/local-$(date +%Y%m%d-%H%M%S)/$CASE_ID}
mkdir -p "$RUN_DIR"
SUMMARY="$RUN_DIR/summary.txt"
CONSOLE="$RUN_DIR/console.log"
: > "$SUMMARY"
: > "$CONSOLE"

PASS=0
FAIL=0
CAP_PID=""
SRV_PID=""

if [ "$CAPTURE_KIND" = pcap ]; then
    MODE_DESC="本机回环（user+net namespace + tools/pcap_capture.py）"
else
    MODE_DESC="本机回环（tcpdump -i lo）"
fi

say() { printf '%s\n' "$*" | tee -a "$CONSOLE"; }
cmd() { printf '\n$ %s\n' "$*" | tee -a "$CONSOLE"; }
pass() { PASS=$((PASS+1)); say "PASS  $*"; printf 'PASS  %s\n' "$*" >> "$SUMMARY"; }
fail() { FAIL=$((FAIL+1)); say "FAIL  $*"; printf 'FAIL  %s\n' "$*" >> "$SUMMARY"; }

cleanup() {
    if [ -n "${SRV_PID:-}" ] && kill -0 "$SRV_PID" 2>/dev/null; then
        kill "$SRV_PID" 2>/dev/null || true
        wait "$SRV_PID" 2>/dev/null || true
    fi
    if [ -n "${CAP_PID:-}" ] && kill -0 "$CAP_PID" 2>/dev/null; then
        kill -INT "$CAP_PID" 2>/dev/null || true
        wait "$CAP_PID" 2>/dev/null || true
    fi
    # sudo 执行时把结果目录交还给调用者，避免 root 所有
    if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ] && [ -d "${RUN_DIR:-}" ]; then
        chown -R "$SUDO_USER:$SUDO_USER" "$RUN_DIR" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

{
    echo "用例标识: $CASE_ID"
    echo "用例名称: $CASE_NAME"
    echo "执行方式: $MODE_DESC"
    echo "主机: $(hostname)"
    echo "开始时间: $(date '+%F %T')"
    echo "端口: $PORT"
    echo ""
} > "$SUMMARY"

say "================================================================"
say "用例：$CASE_ID  $CASE_NAME"
say "主机：$(hostname)"
say "时间：$(date '+%F %T')"
say "结果目录：$RUN_DIR"
say "================================================================"

start_capture() {
    local tag=$1
    local pcap="$RUN_DIR/$tag.pcap"
    local log="$RUN_DIR/$tag.capture.log"

    if [ "$CAPTURE_KIND" = pcap ]; then
        cmd "python3 tools/pcap_capture.py -i lo -w $pcap -p $PORT"
        python3 tools/pcap_capture.py -i lo -w "$pcap" -p "$PORT" > "$log" 2>&1 &
        CAP_PID=$!

        local i
        for i in $(seq 1 50); do
            grep -q '^capturing on' "$log" 2>/dev/null && break
            kill -0 "$CAP_PID" 2>/dev/null || break
            sleep 0.1
        done
        cat "$log" | tee -a "$CONSOLE"
    else
        local opts=""
        if tcpdump --immediate-mode --version >/dev/null 2>&1; then
            opts="--immediate-mode"
        fi
        if [ -n "${SUDO_USER:-}" ]; then
            cmd "sudo tcpdump -i lo -nn $opts -s0 -w $pcap port $PORT"
        else
            cmd "tcpdump -i lo -nn $opts -s0 -w $pcap port $PORT"
        fi
        # 当前已经是 root，直接执行 tcpdump；--immediate-mode 让握手报文尽快落盘
        tcpdump -i lo -nn $opts -s0 -w "$pcap" port "$PORT" > "$log" 2>&1 &
        CAP_PID=$!

        local i
        for i in $(seq 1 50); do
            grep -q 'listening on' "$log" 2>/dev/null && break
            kill -0 "$CAP_PID" 2>/dev/null || break
            sleep 0.1
        done
        cat "$log" | tee -a "$CONSOLE"
    fi

    if ! kill -0 "$CAP_PID" 2>/dev/null; then
        fail "抓包启动失败：$tag"
        CAP_PID=""
        return 1
    fi
    pass "抓包已启动：$tag"
    return 0
}

stop_capture() {
    local tag=$1
    [ -z "${CAP_PID:-}" ] && return 0

    cmd "kill -INT $CAP_PID   # 停止抓包"
    kill -INT "$CAP_PID" 2>/dev/null || true
    wait "$CAP_PID" 2>/dev/null || true
    cat "$RUN_DIR/$tag.capture.log" | tee -a "$CONSOLE"
    CAP_PID=""
    pass "抓包已停止：$tag"
}

start_server() {
    local tag=$1 kex=$2
    local log="$RUN_DIR/server-$tag.log"

    cmd "cd .build/certs && ../../.build/server -kex $kex"
    ( cd .build/certs && ../../.build/server -kex "$kex" ) > "$log" 2>&1 &
    SRV_PID=$!

    local i
    for i in $(seq 1 50); do
        grep -q 'Starting HTTPS server' "$log" 2>/dev/null && break
        kill -0 "$SRV_PID" 2>/dev/null || break
        sleep 0.1
    done
    cat "$log" | tee -a "$CONSOLE"

    if ! kill -0 "$SRV_PID" 2>/dev/null; then
        fail "服务端启动失败：$kex"
        SRV_PID=""
        return 1
    fi
    pass "服务端已启动：$kex"
    return 0
}

stop_server() {
    [ -z "${SRV_PID:-}" ] && return 0

    cmd "kill $SRV_PID   # 停止服务端"
    kill "$SRV_PID" 2>/dev/null || true
    wait "$SRV_PID" 2>/dev/null || true
    SRV_PID=""
    pass "服务端已停止"
}

run_client() {
    local tag=$1 kex=$2 label=$3
    local log="$RUN_DIR/client-$tag.log"

    cmd "cd .build/certs && ../../.build/client -kex $kex -ca server_root_cert1.pem"
    ( cd .build/certs && ../../.build/client -kex "$kex" -ca server_root_cert1.pem ) 2>&1 \
        | tee "$log" | tee -a "$CONSOLE"
    local rc=${PIPESTATUS[0]}

    if [ "$rc" -ne 0 ]; then
        fail "客户端退出码 $rc：$kex"
        return
    fi
    if grep -Fq "$label" "$log" && grep -Fq "Server response:" "$log"; then
        pass "客户端握手成功：$kex（$label）"
    else
        fail "客户端输出缺少 \"$label\" 或 \"Server response:\"：$kex"
    fi
}

run_check() {
    local tag=$1
    local pcap="$RUN_DIR/$tag.pcap"
    local log="$RUN_DIR/check-$tag.log"

    cmd "python3 tools/tls_hello_check.py $pcap --expect X25519"
    python3 tools/tls_hello_check.py "$pcap" --expect X25519 2>&1 \
        | tee "$log" | tee -a "$CONSOLE"
    local rc=${PIPESTATUS[0]}

    if [ "$rc" -ne 0 ]; then
        fail "抓包解析失败：X25519"
        return
    fi

    local missing=""
    grep -Fq "supported_groups(2 个)" "$log" || missing="$missing groups-count"
    grep -Fq "0x6399  X25519Kyber768Draft00" "$log" || missing="$missing 0x6399"
    grep -Fq "0x001d  X25519" "$log" || missing="$missing 0x001d"
    grep -Fq "CH key_share: 组=0x6399(X25519Kyber768Draft00) 长度=1216" "$log" || missing="$missing CH-1216"
    grep -Fq "【ServerHello】共 2 条" "$log" || missing="$missing SH-count"
    grep -Fq "SH key_share: 组=0x001d(X25519) 长度=32" "$log" || missing="$missing SH-32"
    grep -Fq "协商组符合预期: X25519" "$log" || missing="$missing negotiated"
    grep -Fq "总判定: ✅ 全部通过" "$log" || missing="$missing verdict"

    if [ -n "$missing" ]; then
        fail "协商策略断言失败，缺少：$missing"
    else
        pass "协商策略正确：客户端首选 0x6399，服务端按偏好选中 X25519 (0x001d/32)"
    fi
}

TAG=tls-1-7-negotiation
SERVER_KEX="X25519,X25519Kyber1024Draft00"
CLIENT_KEX="X25519Kyber768Draft00,X25519"

say ""
say "==================== TLS-1-7 多密钥交换组协商 ===================="

if ! start_capture "$TAG"; then
    say "抓包启动失败，跳过握手"
elif start_server "$TAG" "$SERVER_KEX"; then
    if grep -Fq "启用的密钥交换组: [X25519 X25519Kyber1024Draft00]" "$RUN_DIR/server-$TAG.log"; then
        pass "服务端优先级正确：[X25519 X25519Kyber1024Draft00]"
    else
        fail "服务端优先级日志不符"
    fi

    run_client "$TAG" "$CLIENT_KEX" "Used X25519"
    stop_server
    sleep 1
    stop_capture "$TAG"
    run_check "$TAG"
else
    stop_capture "$TAG"
    say "服务端启动失败，跳过握手"
fi

say ""
say "==================== TLS-1-7 汇总 ===================="
say "通过: $PASS    失败: $FAIL"
say "结果目录: $RUN_DIR"

{
    echo "结束时间: $(date '+%F %T')"
    echo "合计: $((PASS+FAIL))  通过: $PASS  失败: $FAIL"
    if [ "$FAIL" -gt 0 ]; then
        echo "结论: FAIL"
    else
        echo "结论: PASS"
    fi
} >> "$SUMMARY"

if [ "$FAIL" -gt 0 ]; then
    exit 1
fi

#!/usr/bin/env bash
# TLS-1-5 ClientHello 消息格式验证（本机回环）
#
# 用法：
#   bash tls-test-scripts/local/TLS-1-5.sh          # 系统支持非特权 userns 时
#   sudo bash tls-test-scripts/local/TLS-1-5.sh     # 不支持时用这个
#
# 说明：
#   1. 用 .build/e2e 一条命令同时启动服务端和客户端；
#   2. 抓取 8099 端口的 ClientHello，验证 6 个 supported_groups、
#      TLS 1.3、legacy_version=0x0303，以及首组 key_share 0xfe34/865；
#   3. 每条实际执行的命令都会以 "$ ..." 形式打印到终端，便于截图留证；
#   4. 结果保存在 tls-test-scripts/results/local-<时间戳>/TLS-1-5/。
set -uo pipefail

SCRIPT_PATH=$(readlink -f -- "${BASH_SOURCE[0]}")
SCRIPT_DIR=$(cd -- "$(dirname -- "$SCRIPT_PATH")" && pwd)
ROOT=$(cd -- "$SCRIPT_DIR/../.." && pwd)
cd "$ROOT" || exit 1

CASE_ID=TLS-1-5
CASE_NAME="ClientHello消息格式验证"
PORT=8099

# 抓包方式：
#   root（sudo bash ...）        -> 直接用 tcpdump
#   普通用户但 unshare 可用      -> 进 user+net namespace，用 pcap_capture.py
#   普通用户且 unshare 不可用    -> 提示用 sudo 运行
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
    if [ -n "${CAP_PID:-}" ] && kill -0 "$CAP_PID" 2>/dev/null; then
        kill -INT "$CAP_PID" 2>/dev/null || true
        wait "$CAP_PID" 2>/dev/null || true
    fi
    # sudo 执行时把结果目录交还给调用者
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

run_e2e() {
    local log="$RUN_DIR/e2e.log"

    cmd ".build/e2e -cert .build/certs/server_root_cert1.pem -key .build/certs/server_root_key1.pem -ca .build/certs/server_root_cert1.pem -addr localhost:$PORT"
    .build/e2e \
        -cert .build/certs/server_root_cert1.pem \
        -key .build/certs/server_root_key1.pem \
        -ca .build/certs/server_root_cert1.pem \
        -addr "localhost:$PORT" 2>&1 | tee "$log" | tee -a "$CONSOLE"
    local rc=${PIPESTATUS[0]}

    if [ "$rc" -ne 0 ]; then
        fail "e2e 端到端握手失败（退出码 $rc）"
        return
    fi
    if grep -Fq "客户端和服务器交互完成" "$log" \
       && grep -Fq "使用密钥交换算法: SM2Kyber512Draft00" "$log"; then
        pass "e2e 端到端握手完成，协商 SM2Kyber512Draft00"
    else
        fail "e2e 输出缺少握手完成标记或 SM2Kyber512Draft00"
    fi
}

run_check() {
    local tag=$1
    local pcap="$RUN_DIR/$tag.pcap"
    local log="$RUN_DIR/check-$tag.log"

    cmd "python3 tools/tls_hello_check.py $pcap"
    python3 tools/tls_hello_check.py "$pcap" 2>&1 | tee "$log" | tee -a "$CONSOLE"
    local rc=${PIPESTATUS[0]}

    if [ "$rc" -ne 0 ]; then
        fail "ClientHello 解析失败"
        return
    fi

    local missing=""
    grep -Fq "legacy_version(记录层显示值): 0x0303" "$log" || missing="$missing legacy_version"
    grep -Fq "支持的协议版本(supported_versions): TLS 1.3" "$log" || missing="$missing TLS1.3"
    grep -Fq "supported_groups(6 个)" "$log" || missing="$missing groups-count"
    grep -Fq "0xfe34  SM2Kyber512Draft00" "$log" || missing="$missing 0xfe34"
    grep -Fq "0xfe30  X25519Kyber512Draft00" "$log" || missing="$missing 0xfe30"
    grep -Fq "0xfe36  X25519Kyber1024Draft00" "$log" || missing="$missing 0xfe36"
    grep -Fq "0xfe37  SM2Kyber1024Draft00" "$log" || missing="$missing 0xfe37"
    grep -Fq "0x6399  X25519Kyber768Draft00" "$log" || missing="$missing 0x6399"
    grep -Fq "0x001d  X25519" "$log" || missing="$missing 0x001d"
    grep -Fq "CH key_share: 组=0xfe34(SM2Kyber512Draft00) 长度=865" "$log" || missing="$missing CH-865"
    grep -Fq "SH key_share: 组=0xfe34(SM2Kyber512Draft00) 长度=897" "$log" || missing="$missing SH-897"

    if [ -n "$missing" ]; then
        fail "ClientHello 字段断言失败，缺少：$missing"
    else
        pass "ClientHello 格式正确：TLS 1.3、6 个 supported_groups、首组 0xfe34/865"
    fi
}

start_capture "tls-1-5-clienthello" || exit 1
run_e2e
sleep 1
stop_capture "tls-1-5-clienthello"
run_check "tls-1-5-clienthello"

say ""
say "==================== TLS-1-5 汇总 ===================="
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

#!/usr/bin/env bash
# 顺序执行 TLS-1-8 ～ TLS-3-5（最新大纲的剩余 19 条用例）
#
# 用法：
#   sudo bash tls-test-scripts/local/run-tls-1-8-to-3-5.sh
#   ONLY=TLS-1-8,TLS-1-9 sudo bash ...      # 只跑指定用例
#
# 说明：
#   1. 默认用 sudo 运行；普通用户且系统支持 userns 时脚本会自动进入网络命名空间；
#   2. 所有实际执行的用例命令都会打印到终端（TRACE=1）；
#   3. 结果保存在 tls-test-scripts/results/local-seq-<时间戳>/；
#   4. TLS-1-14 / TLS-1-15 复用 补充测试/ 下现成的一键脚本。
set -uo pipefail

SCRIPT_PATH=$(readlink -f -- "${BASH_SOURCE[0]}")
SCRIPT_DIR=$(cd -- "$(dirname -- "$SCRIPT_PATH")" && pwd)
ROOT=$(cd -- "$SCRIPT_DIR/../.." && pwd)
cd "$ROOT" || exit 1

SUITE_DIR=${SUITE_DIR:-$ROOT/tls-test-scripts/results/local-seq-$(date +%Y%m%d-%H%M%S)}
mkdir -p "$SUITE_DIR/cases"
MASTER_LOG="$SUITE_DIR/run.log"
: > "$MASTER_LOG"

# ---- 环境：普通用户尝试进 userns；root 直接运行但强制用 pcap_capture ----
if [ "${IN_NETNS:-0}" != 1 ] && [ "$(id -u)" -ne 0 ]; then
    if command -v unshare >/dev/null 2>&1 && unshare -rn true 2>/dev/null; then
        exec unshare -rn env IN_NETNS=1 SUPP_IN_NETNS=1 SUITE_DIR="$SUITE_DIR" \
            bash "$SCRIPT_PATH" "$@"
    fi
    cat >&2 <<EOF
当前系统不允许普通用户创建 user+net namespace。
请改用：
    sudo bash $SCRIPT_PATH
EOF
    exit 1
fi

export IN_NETNS=1
export SUPP_IN_NETNS=1
ip link set lo up 2>/dev/null || true
export MODE=server
export SERVER_HOST=127.0.0.1
export SERVER_PORT=8080
export SERVER_PORT_HQC=8181
export SERVER_PORT_POLICY=8082
export SERVER_PORT_BENCH=8099
export SERVER_PORT_EXPIRED=8111
export CAPTURE_IFACE=lo
export TRACE=1
export RUN_DIR="$SUITE_DIR/cases"
export PERF_N=${PERF_N:-20}
export CONCURRENCY_N=${CONCURRENCY_N:-100}
export CONCURRENCY_C=${CONCURRENCY_C:-10}
export LOAD_LOOPS=${LOAD_LOOPS:-20}
export NETEM_N=${NETEM_N:-200}
export NETEM_C=${NETEM_C:-10}
export NETEM_FULL=${NETEM_FULL:-1}
export CLASSIC_KEX=${CLASSIC_KEX:-X25519}
export HYBRID_KEX=${HYBRID_KEX:-SM2Kyber512Draft00}
export HRR_KEX=${HRR_KEX:-DummyKex,X25519}
export OUR_KEX=${OUR_KEX:-X25519Kyber768Draft00}
export MB_N=${MB_N:-20}
export MB_C=${MB_C:-5}
# 本机没有 pidstat 时用 /bin/true 占位，CPU/RSS 由随后的 /proc 与 ps 采样提供。
export PIDSTAT=${PIDSTAT:-/bin/true}

ONLY=${ONLY:-}
should_run() { [ -z "$ONLY" ] || [[ ",$ONLY," == *",$1,"* ]]; }

say() { printf '%s\n' "$*" | tee -a "$MASTER_LOG"; }
header() { say ""; say "================================================================"; say "$*"; say "================================================================"; }

declare -A SRV_PIDS=()
CASE_IDS=()
CASE_RESULTS=()
CASE_COUNTS=()

record_case() {
    CASE_IDS+=("$1")
    CASE_RESULTS+=("$2")
    CASE_COUNTS+=("$3")
    say "  => $1: $2  $3"
}

stop_bg() {
    local port=$1 pid=${SRV_PIDS[$1]:-}
    [ -z "$pid" ] && return 0
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    unset 'SRV_PIDS[$port]'
}

stop_all() {
    local p
    for p in "${!SRV_PIDS[@]}"; do stop_bg "$p"; done
}
trap 'stop_all' EXIT
trap 'stop_all; exit 130' INT TERM

port_busy() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

wait_port() {
    local port=$1 i
    for i in $(seq 1 100); do
        if port_busy "$port"; then return 0; fi
        sleep 0.1
    done
    return 1
}

start_bg() { # <port> <log> <command...>
    local port=$1 log=$2
    shift 2
    if port_busy "$port"; then
        say "  [WARN] 端口 $port 已被占用，跳过启动"
        return 1
    fi
    say "  \$ $*"
    "$@" > "$log" 2>&1 &
    SRV_PIDS[$port]=$!
    if ! wait_port "$port" 15; then
        say "  [WARN] 端口 $port 未就绪，见 $log"
        return 1
    fi
    return 0
}

start_server() { # <port> [kex] [bin]
    local port=$1 kex=${2:-} bin=${3:-.build/server}
    local log="$SUITE_DIR/server-$port.log"
    local -a args=("$bin" -addr ":$port"
        -cert .build/certs/server_root_cert1.pem
        -key .build/certs/server_root_key1.pem)
    [ -n "$kex" ] && args+=(-kex "$kex")
    start_bg "$port" "$log" "${args[@]}"
}

start_server_cert() { # <port> <cert> <key>
    local port=$1 cert=$2 key=$3
    local log="$SUITE_DIR/server-$port.log"
    start_bg "$port" "$log" .build/server -addr ":$port" -cert "$cert" -key "$key"
}

start_bench() { # <port> [kex]
    local port=$1 kex=${2:-}
    local log="$SUITE_DIR/tlsbench-$port.log"
    local -a args=(.build/tlsbench -mode server -addr ":$port"
        -cert .build/certs/server_root_cert1.pem
        -key .build/certs/server_root_key1.pem)
    [ -n "$kex" ] && args+=(-kex "$kex")
    start_bg "$port" "$log" "${args[@]}"
}

read_summary() { # <file> -> sets CONCL / COUNTS
    local f=$1
    CONCL=""
    COUNTS=""
    if [ -f "$f" ]; then
        CONCL=$(grep -m1 '^结论:' "$f" | sed 's/^结论:[[:space:]]*//')
        COUNTS=$(grep -m1 '^通过:' "$f" | sed 's/^通过:[[:space:]]*//')
    fi
}

run_case_script() { # <id> <script>
    local id=$1 script=$2
    local sum="$RUN_DIR/$id/summary.txt"
    header "$id  $(basename "$script" .sh)"
    say "  \$ bash $script"
    bash "$script" 2>&1 | tee -a "$MASTER_LOG"
    local rc=${PIPESTATUS[0]}
    read_summary "$sum"
    local result
    if [ "$CONCL" = "SKIP" ]; then
        result=SKIP
    elif [ "$CONCL" = "PASS" ] && [ "$rc" -eq 0 ]; then
        result=PASS
    else
        result=FAIL
        [ -z "$CONCL" ] && CONCL="NO-SUMMARY(rc=$rc)"
    fi
    [ -z "$COUNTS" ] && COUNTS="rc=$rc"
    record_case "$id" "$result" "$CONCL $COUNTS"
}

run_supp_case() { # <id> <script> <summary>
    local id=$1 script=$2 sum=$3
    local local_sum="$RUN_DIR/$id/summary.txt"
    mkdir -p "$RUN_DIR/$id"
    header "$id  $(basename "$(dirname "$script")")"
    say "  \$ bash $script"
    bash "$script" 2>&1 | tee -a "$MASTER_LOG"
    local rc=${PIPESTATUS[0]}
    read_summary "$sum"
    cp -f "$sum" "$local_sum" 2>/dev/null || true
    local result
    if [ "$CONCL" = "SKIP" ]; then
        result=SKIP
    elif [ "$CONCL" = "PASS" ]; then
        result=PASS
    else
        result=FAIL
        [ -z "$CONCL" ] && CONCL="NO-SUMMARY(rc=$rc)"
    fi
    [ -z "$COUNTS" ] && COUNTS="rc=$rc"
    record_case "$id" "$result" "$CONCL $COUNTS"
}

skip_case() { # <id> <reason>
    header "$1"
    say "  [SKIP] $2"
    record_case "$1" "SKIP" "$2"
}

header "TLS 顺序测试 TLS-1-8 ～ TLS-3-5"
say "结果目录: $SUITE_DIR"
say "主机: $(hostname)    时间: $(date '+%F %T')"
say "抓包: pcap_capture.py（IN_NETNS=1）    TRACE=1（打印实际命令）"
say "本轮截图取样：PERF_N=$PERF_N 并发=$CONCURRENCY_N/$CONCURRENCY_C LOAD_LOOPS=$LOAD_LOOPS NETEM=$NETEM_N/$NETEM_C MB=$MB_N/$MB_C（全量数据见历史结果）"

# ---------------- TLS-1-8 / TLS-1-9：X25519 服务端 ----------------
if should_run TLS-1-8 || should_run TLS-1-9; then
    if start_server 8080 X25519; then
        should_run TLS-1-8 && run_case_script "TLS-1-8" "tls-test-scripts/TLS-1-8 异常协议版本处理.sh"
        should_run TLS-1-9 && run_case_script "TLS-1-9" "tls-test-scripts/TLS-1-9 无效密钥交换组处理.sh"
    else
        should_run TLS-1-8 && record_case "TLS-1-8" "FAIL" "8080 服务端启动失败"
        should_run TLS-1-9 && record_case "TLS-1-9" "FAIL" "8080 服务端启动失败"
    fi
    stop_bg 8080
fi

# ---------------- TLS-1-10：有效 + 过期证书 ----------------
if should_run TLS-1-10; then
    if start_server 8080 "" && start_server_cert 8111 \
        tls-hybrid/server/server_root_cert1.pem tls-hybrid/server/server_root_key1.pem; then
        run_case_script "TLS-1-10" "tls-test-scripts/TLS-1-10 证书有效性验证.sh"
    else
        record_case "TLS-1-10" "FAIL" "8080/8111 服务端启动失败"
    fi
    stop_bg 8080
    stop_bg 8111
fi

# ---------------- TLS-1-11：加密通信 ----------------
if should_run TLS-1-11; then
    if start_server 8080 ""; then
        run_case_script "TLS-1-11" "tls-test-scripts/TLS-1-11 加密通信验证.sh"
    else
        record_case "TLS-1-11" "FAIL" "8080 服务端启动失败"
    fi
    stop_bg 8080
fi

# ---------------- TLS-1-12：混合密钥拼接（普通 + HQC） ----------------
if should_run TLS-1-12; then
    if start_server 8080 "" && start_server 8181 "" .build/server_hqc; then
        run_case_script "TLS-1-12" "tls-test-scripts/TLS-1-12 混合密钥拼接.sh"
    else
        record_case "TLS-1-12" "FAIL" "8080/8181 服务端启动失败"
    fi
    stop_bg 8080
    stop_bg 8181
fi

# ---------------- TLS-1-13：异构 Sig/KEM 认证 ----------------
if should_run TLS-1-13; then
    run_case_script "TLS-1-13" "tls-test-scripts/TLS-1-13 混合密钥拼接.sh"
fi

# ---------------- TLS-1-14 / TLS-1-15：补充测试现成脚本 ----------------
if should_run TLS-1-14; then
    run_supp_case "TLS-1-14" \
        "$ROOT/补充测试/TLS-1-14 SLH-DSA证书认证/run.sh" \
        "$ROOT/补充测试/TLS-1-14 SLH-DSA证书认证/results/summary.txt"
fi
if should_run TLS-1-15; then
    run_supp_case "TLS-1-15" \
        "$ROOT/补充测试/TLS-1-15 X25519与END-1024混合密钥交换/run.sh" \
        "$ROOT/补充测试/TLS-1-15 X25519与END-1024混合密钥交换/results/summary.txt"
fi

# ---------------- TLS-2-1 / 2-2 / 2-3 / 2-4：tlsbench ----------------
if should_run TLS-2-1; then
    if start_bench 8099 SM2Kyber512Draft00; then
        run_case_script "TLS-2-1" "tls-test-scripts/TLS-2-1 SM2Kyber512Draft00单连接建立耗时.sh"
    else
        record_case "TLS-2-1" "FAIL" "tlsbench 服务端启动失败"
    fi
    stop_bg 8099
fi

if should_run TLS-2-2; then
    if start_bench 8099 X25519Kyber512Draft00; then
        run_case_script "TLS-2-2" "tls-test-scripts/TLS-2-2 X25519Kyber512Draft00单连接建立耗时.sh"
    else
        record_case "TLS-2-2" "FAIL" "tlsbench 服务端启动失败"
    fi
    stop_bg 8099
fi

if should_run TLS-2-3 || should_run TLS-2-4; then
    if start_bench 8099 X25519Kyber1024Draft00; then
        should_run TLS-2-3 && run_case_script "TLS-2-3" "tls-test-scripts/TLS-2-3 X25519Kyber1024Draft00单连接建立耗时.sh"
        should_run TLS-2-4 && run_case_script "TLS-2-4" "tls-test-scripts/TLS-2-4 并发多个TLS连接建立耗时.sh"
    else
        should_run TLS-2-3 && record_case "TLS-2-3" "FAIL" "tlsbench 服务端启动失败"
        should_run TLS-2-4 && record_case "TLS-2-4" "FAIL" "tlsbench 服务端启动失败"
    fi
    stop_bg 8099
fi

# ---------------- TLS-2-5：服务器资源消耗 ----------------
if should_run TLS-2-5; then
    run_case_script "TLS-2-5" "tls-test-scripts/TLS-2-5 服务器资源消耗.sh"
fi

# ---------------- TLS-2-6：握手延迟与鲁棒性 ----------------
if should_run TLS-2-6; then
    if start_bench 8099 && start_server 8080 ""; then
        run_case_script "TLS-2-6" "tls-test-scripts/local/TLS-2-6.sh"
    else
        record_case "TLS-2-6" "FAIL" "8099/8080 服务端启动失败"
    fi
    stop_bg 8099
    stop_bg 8080
fi

# ---------------- TLS-3-1 / 3-2 / 3-3：8080 全组服务端 ----------------
if should_run TLS-3-1 || should_run TLS-3-2 || should_run TLS-3-3; then
    if start_server 8080 ""; then
        should_run TLS-3-1 && run_case_script "TLS-3-1" "tls-test-scripts/TLS-3-1 协商结果事件记录验证.sh"
        should_run TLS-3-2 && run_case_script "TLS-3-2" "tls-test-scripts/TLS-3-2 TLS ExportKeyingMaterial密钥材料导出验证.sh"
        should_run TLS-3-3 && run_case_script "TLS-3-3" "tls-test-scripts/TLS-3-3 X25519传统密钥交换回退验证.sh"
    else
        should_run TLS-3-1 && record_case "TLS-3-1" "FAIL" "8080 服务端启动失败"
        should_run TLS-3-2 && record_case "TLS-3-2" "FAIL" "8080 服务端启动失败"
        should_run TLS-3-3 && record_case "TLS-3-3" "FAIL" "8080 服务端启动失败"
    fi
    stop_bg 8080
fi

# ---------------- TLS-3-4 / 3-5：编译验证（脚本自起服务端） ----------------
if should_run TLS-3-4; then
    run_case_script "TLS-3-4" "tls-test-scripts/TLS-3-4 Linux平台编译与运行验证.sh"
fi
if should_run TLS-3-5; then
    run_case_script "TLS-3-5" "tls-test-scripts/TLS-3-5 Windows目标平台交叉编译验证.sh"
fi

stop_all

# ---------------- 汇总 ----------------
header "顺序执行汇总"
FAILED=0
SKIPPED=0
i=0
while [ "$i" -lt "${#CASE_IDS[@]}" ]; do
    say "$(printf '%-10s %-5s %s' "${CASE_IDS[$i]}" "${CASE_RESULTS[$i]}" "${CASE_COUNTS[$i]}")"
    [ "${CASE_RESULTS[$i]}" = "FAIL" ] && FAILED=$((FAILED + 1))
    [ "${CASE_RESULTS[$i]}" = "SKIP" ] && SKIPPED=$((SKIPPED + 1))
    i=$((i + 1))
done
say ""
say "用例数: ${#CASE_IDS[@]}    失败: $FAILED    跳过: $SKIPPED"
say "结果目录: $SUITE_DIR"

{
    echo "用例数: ${#CASE_IDS[@]}  失败: $FAILED  跳过: $SKIPPED"
    echo "结果目录: $SUITE_DIR"
} > "$SUITE_DIR/summary.txt"

if [ "$FAILED" -gt 0 ]; then
    exit 1
fi

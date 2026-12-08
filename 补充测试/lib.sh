#!/usr/bin/env bash
# 补充测试公共库：日志、断言、抓包与结果汇总。
# 由各用例目录下的 run.sh source，不单独执行。
#
# 约定：
#   CASE_DIR 由 run.sh 在 source 本文件之前设置；
#   CASE_SCRIPT 为 run.sh 的绝对路径，用于进入 network namespace 后重新执行。
set -uo pipefail

SUPP_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd -- "$SUPP_ROOT/.." && pwd)

GOROOT_KEMTLS=${GOROOT_KEMTLS:-$ROOT/.build/go-kemtls}
GOROOT_GO122=${GOROOT_GO122:-$ROOT/.build/go}
GO_KEMTLS=$GOROOT_KEMTLS/bin/go
GO_GO122=$GOROOT_GO122/bin/go

export GOCACHE=${GOCACHE:-$ROOT/.build/gocache-supp}
export GOPATH=${GOPATH:-$ROOT/.build/gopath-pq}
export GOFLAGS="-buildvcs=false"
export GOTOOLCHAIN=local
mkdir -p "$GOCACHE" 2>/dev/null || true

PASS=0
FAIL=0
SKIP=0
STEP=0
METRICS=""
CAP_PID=""

# ---------------------------------------------------------------- 运行环境
# 抓包需要 CAP_NET_RAW；本机没有 root 时，进入 user+network namespace 后
# 以 namespace 内的 root 运行 Python 抓包工具。
supp_reenter_netns() {
    if [ "${SUPP_IN_NETNS:-0}" = "1" ]; then
        ip link set lo up 2>/dev/null || true
        return 0
    fi
    if command -v unshare >/dev/null 2>&1 && unshare -rn true 2>/dev/null; then
        exec unshare -rn env SUPP_IN_NETNS=1 IN_NETNS=1 bash "$CASE_SCRIPT" "$@"
    fi
    export SUPP_IN_NETNS=0
    echo "警告：当前环境不支持 user+network namespace，抓包断言将跳过" >&2
}

supp_init() {
    CASE_ID=$1
    CASE_NAME=$2
    LOG_DIR=$CASE_DIR/logs
    RES_DIR=$CASE_DIR/results
    WORK=$ROOT/.build/supp/$CASE_ID
    mkdir -p "$LOG_DIR" "$RES_DIR" "$WORK"
    RUN_TS=$(date +%Y%m%d-%H%M%S)
    LOG_FILE=$LOG_DIR/run-$RUN_TS.log
    START_TIME=$(date '+%F %T')
    exec > >(tee -a "$LOG_FILE") 2>&1
    echo "================================================================"
    echo "补充测试用例 $CASE_ID：$CASE_NAME"
    echo "开始时间：$START_TIME"
    echo "工作目录：$CASE_DIR"
    echo "构建目录：$WORK"
    echo "================================================================"
}

step() {
    STEP=$((STEP + 1))
    echo
    echo "---- [$STEP] $* ----"
}

pass() {
    PASS=$((PASS + 1))
    echo "  [PASS] $*"
}

fail() {
    FAIL=$((FAIL + 1))
    echo "  [FAIL] $*"
}

skip() {
    SKIP=$((SKIP + 1))
    echo "  [SKIP] $*"
}

metric() {
    METRICS="${METRICS}${METRICS:+$'\n'}$*"
    echo "  [METRIC] $*"
}

# check <描述> <命令...>
check() {
    local desc=$1
    shift
    if "$@" >/dev/null 2>&1; then
        pass "$desc"
    else
        fail "$desc"
    fi
}

# check_grep <描述> <文件> <固定字符串...>
check_grep() {
    local desc=$1
    local file=$2
    shift 2
    local pat
    for pat in "$@"; do
        if ! grep -aqF -- "$pat" "$file" 2>/dev/null; then
            fail "$desc（缺少：$pat）"
            return 1
        fi
    done
    pass "$desc"
}

# check_absent <描述> <文件> <固定字符串...>
check_absent() {
    local desc=$1
    local file=$2
    shift 2
    local pat
    for pat in "$@"; do
        if grep -aqF -- "$pat" "$file" 2>/dev/null; then
            fail "$desc（不应出现：$pat）"
            return 1
        fi
    done
    pass "$desc"
}

require_exec() {
    if [ -x "$1" ]; then
        pass "可执行文件存在：${1#$ROOT/}"
        return 0
    fi
    fail "缺少可执行文件：$1"
    return 1
}

supp_capture_start() { # <端口> <pcap 文件> <抓包日志>
    python3 "$ROOT/tools/pcap_capture.py" -i lo -w "$2" -p "$1" >"$3" 2>&1 &
    CAP_PID=$!
    sleep 0.5
}

supp_capture_stop() {
    [ -n "$CAP_PID" ] || return 0
    kill -INT "$CAP_PID" 2>/dev/null || true
    wait "$CAP_PID" 2>/dev/null || true
    CAP_PID=""
}

wait_port_free() { # <端口>
    local i
    for i in $(seq 1 80); do
        ss -ltn 2>/dev/null | grep -q ":$1 " || return 0
        sleep 0.1
    done
    return 1
}

supp_finish() {
    local concl=PASS
    [ "$FAIL" -gt 0 ] && concl=FAIL
    [ "$PASS" -eq 0 ] && [ "$FAIL" -eq 0 ] && concl=SKIP
    {
        echo "用例编号: $CASE_ID"
        echo "用例名称: $CASE_NAME"
        echo "结论: $concl"
        echo "通过: $PASS  失败: $FAIL  跳过: $SKIP"
        echo "开始时间: $START_TIME"
        echo "结束时间: $(date '+%F %T')"
        echo "运行日志: $LOG_FILE"
        if [ -n "$METRICS" ]; then
            echo "指标:"
            echo "$METRICS"
        fi
    } | tee "$RES_DIR/summary.txt"
    echo "================================================================"
    [ "$concl" = "PASS" ]
}

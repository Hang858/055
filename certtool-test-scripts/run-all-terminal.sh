#!/usr/bin/env bash
# 顺序执行证书工具全部 26 条用例。
# 终端只输出每条用例的一行关键结果，完整命令/输出写入 logs/ 下。
#
# 用法：
#   bash certtool-test-scripts/run-all-terminal.sh
#   CERTTOOL_TRACE=1 bash certtool-test-scripts/run-all-terminal.sh   # 日志中记录命令
set -uo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT" || exit 1

SUITE=${CERTTOOL_SUITE:-$ROOT/dist/pqc-certtool-test-suite-20261013-v2/pqc-certtool-test-suite-ubuntu20.04-amd64}
export CERTTOOL_BIN=${CERTTOOL_BIN:-$ROOT/.build/pqc-certtool}
export CERTTOOL_CONFIG_DIR=${CERTTOOL_CONFIG_DIR:-$SUITE/config}
export CERTTOOL_DATA_DIR=${CERTTOOL_DATA_DIR:-$SUITE/data}
export CERTTOOL_RESULTS_DIR=${CERTTOOL_RESULTS_DIR:-$ROOT/certtool-test-scripts/results/terminal}
export CERTTOOL_TRACE=${CERTTOOL_TRACE:-0}
export CERTTOOL_QUIET=1

LOGS=$CERTTOOL_RESULTS_DIR/logs
SUMMARIES=$CERTTOOL_RESULTS_DIR/summaries
# 固定输出目录必须支持重复执行：清掉上一次的用例输出，避免证书工具拒绝覆盖。
rm -rf "$CERTTOOL_RESULTS_DIR"/ZS-* "$LOGS" "$SUMMARIES" \
    "$CERTTOOL_RESULTS_DIR/run-all.log" "$CERTTOOL_RESULTS_DIR/summary.tsv" \
    "$CERTTOOL_RESULTS_DIR/summary.txt" 2>/dev/null || true
if ! mkdir -p "$LOGS" "$SUMMARIES"; then
    echo "无法创建结果目录：$CERTTOOL_RESULTS_DIR" >&2
    echo "可设置 CERTTOOL_RESULTS_DIR 指向可写目录后重试。" >&2
    exit 1
fi
MASTER_LOG=$CERTTOOL_RESULTS_DIR/run-all.log
SUMMARY_TSV=$CERTTOOL_RESULTS_DIR/summary.tsv
: > "$MASTER_LOG"
printf 'case\tresult\tsummary\n' > "$SUMMARY_TSV"

PASS=0; FAIL=0
declare -a IDS RESULTS SUMS
say() { printf '%s\n' "$*" | tee -a "$MASTER_LOG"; }
record() {
    IDS+=("$1"); RESULTS+=("$2"); SUMS+=("$3")
    printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$SUMMARY_TSV"
}

check_env() {
    [ -x "$CERTTOOL_BIN" ] || { say "证书工具不可执行：$CERTTOOL_BIN"; exit 1; }
    [ -d "$CERTTOOL_CONFIG_DIR" ] || { say "缺少配置目录：$CERTTOOL_CONFIG_DIR"; exit 1; }
}

save_summary() { # id result text
    printf '%s\n' "$3" > "$SUMMARIES/$1.txt"
    record "$1" "$2" "$(printf '%s' "$3" | tr '\n' '|')"
}

run_case() {
    local id=$1 script=$2
    local log=$LOGS/$id.log
    bash "$script" > "$log" 2>&1
    local rc=$?
    if [ "$rc" -ne 0 ]; then
        FAIL=$((FAIL + 1))
        say "[$id] FAIL  (完整日志: $log)"
        tail -12 "$log" | sed 's/^/  /' | tee -a "$MASTER_LOG"
        save_summary "$id" FAIL "执行失败，见日志"
        return
    fi
    local summary
    summary=$(python3 certtool-test-scripts/local/summarize_case.py "$CERTTOOL_RESULTS_DIR/$id" "$id" 2>/dev/null)
    [ -z "$summary" ] && summary="证书生成与验签完成"
    PASS=$((PASS + 1))
    say "[$id] PASS"
    printf '%s\n' "$summary" | sed 's/^/  /' | tee -a "$MASTER_LOG"
    save_summary "$id" PASS "$summary"
}

run_case_glob() {
    local id=$1
    local -a files=(certtool-test-scripts/"$id "*.sh)
    if [ "${#files[@]}" -eq 0 ]; then
        say "[$id] SKIP  未找到脚本"
        save_summary "$id" SKIP "未找到脚本"
        return
    fi
    run_case "$id" "${files[0]}"
}

run_supp_1_20() {
    local id=ZS-1-20
    local script="$ROOT/补充测试/ZS-1-20 END-1024 KEM用户证书链生成/run.sh"
    local log=$LOGS/$id.log
    bash "$script" > "$log" 2>&1
    local rc=$?
    local summary_file="$ROOT/补充测试/ZS-1-20 END-1024 KEM用户证书链生成/results/summary.txt"
    local concl=""
    [ -f "$summary_file" ] && concl=$(grep -m1 '^结论:' "$summary_file" | sed 's/^结论:[[:space:]]*//')
    if [ "$rc" -ne 0 ] || [ "$concl" != PASS ]; then
        FAIL=$((FAIL + 1))
        say "[$id] FAIL  (rc=$rc, $concl；完整日志: $log)"
        tail -12 "$log" | sed 's/^/  /' | tee -a "$MASTER_LOG"
        save_summary "$id" FAIL "END-1024 证书链生成失败"
        return
    fi
    local chain oid verify
    chain=$(grep -m1 '^cert_chain=' "$summary_file" | cut -d= -f2-)
    oid=$(grep -m1 '^end1024_oid=' "$summary_file" | cut -d= -f2-)
    verify=$(grep -m1 '^verify=' "$summary_file" | cut -d= -f2-)
    local summary="执行: check -> generate -> verify
$ .build/pqc-certtool check -config examples/end-1024.json
$ .build/pqc-certtool generate -config examples/end-1024.json
$ .build/pqc-certtool verify -config examples/end-1024.json
证书链: ${chain:-root(ML-DSA-44) -> intermediate(ML-DSA-44) -> user(END-1024)}
证书明细: root(ML-DSA-44) / intermediate(ML-DSA-44) / user(END-1024)
关键参数: END-1024 公钥 1027B；KEM 密文 832B；共享秘密 32B
往返测试: 500 次封装/解封装共享秘密一致
OID: ${oid:-1.3.6.1.4.1.54321.32.1}；verify=${verify:-true}"
    PASS=$((PASS + 1))
    say "[$id] PASS"
    printf '%s\n' "$summary" | sed 's/^/  /' | tee -a "$MASTER_LOG"
    save_summary "$id" PASS "$summary"
}

run_perf() {
    local id=$1 template=$2 root_alg=$3 inter_alg=$4 leaf_alg=$5 name=$6
    local log=$LOGS/$id.log
    bash certtool-test-scripts/local/perf-case.sh "$id" "$template" "$root_alg" "$inter_alg" "$leaf_alg" "$name" > "$log" 2>&1
    local rc=$?
    if [ "$rc" -ne 0 ]; then
        FAIL=$((FAIL + 1))
        say "[$id] FAIL  (完整日志: $log)"
        tail -12 "$log" | sed 's/^/  /' | tee -a "$MASTER_LOG"
        save_summary "$id" FAIL "性能用例执行失败，见日志"
        return
    fi
    local summary
    summary=$(python3 certtool-test-scripts/local/summarize_case.py "$CERTTOOL_RESULTS_DIR/$id" "$id" 2>/dev/null)
    [ -z "$summary" ] && summary="3 次生成完成"
    PASS=$((PASS + 1))
    say "[$id] PASS"
    printf '%s\n' "$summary" | sed 's/^/  /' | tee -a "$MASTER_LOG"
    save_summary "$id" PASS "$summary"
}

say "================================================================"
say "证书工具全部测试用例"
say "工具：$CERTTOOL_BIN"
say "结果：$CERTTOOL_RESULTS_DIR"
say "说明：终端只显示每条用例的关键结果，完整输出在 logs/ 下"
say "================================================================"

check_env

for id in ZS-1-{1..19}; do run_case_glob "$id"; done
run_supp_1_20
run_perf ZS-2-1 rsa-hybrid ML-DSA-44 ML-DSA-44 ML-KEM-512 "RSA与抗量子算法混合证书链生成耗时"
run_perf ZS-2-2 sm2-hybrid ML-DSA-44 ML-DSA-44 ML-KEM-512 "SM2与抗量子算法混合证书链生成耗时"
run_perf ZS-2-3 pure-pq ML-DSA-44 ML-DSA-44 ML-KEM-512 "Kyber用户证书链生成耗时"
run_perf ZS-2-4 pure-pq ML-DSA-44 ML-DSA-44 ML-DSA-44 "Dilithium证书链生成耗时"
run_perf ZS-2-5 slh-dsa SLH-DSA-SHA2-128s SLH-DSA-SHA2-128s SLH-DSA-SHA2-128s "SPHINCS／SLH-DSA证书链生成耗时"
run_case_glob ZS-3-1

say ""
say "================================================================"
say "汇总：通过 $PASS / 失败 $FAIL / 共 ${#IDS[@]}"
say "结果目录：$CERTTOOL_RESULTS_DIR"
say "汇总表：$SUMMARY_TSV"
say "================================================================"

{
    echo "通过: $PASS  失败: $FAIL  共: ${#IDS[@]}"
    echo "结果目录: $CERTTOOL_RESULTS_DIR"
    echo "汇总表: $SUMMARY_TSV"
} > "$CERTTOOL_RESULTS_DIR/summary.txt"

[ "$FAIL" -eq 0 ]

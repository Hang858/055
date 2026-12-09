#!/usr/bin/env bash
# 顺序执行证书工具全部 26 条用例，并把每条命令与输出打印到终端。
#
# 用法：
#   bash certtool-test-scripts/run-all-terminal.sh
#
# 说明：
#   1. 使用仓库内 .build/pqc-certtool 和 dist 测试套件里的 config/data；
#   2. ZS-1-1～ZS-1-19、ZS-3-1 调现有单用例脚本；
#   3. ZS-1-20 调补充测试一键脚本；
#   4. ZS-2-1～ZS-2-5 调 local/perf-case.sh，分别覆盖 RSA/SM2/Kyber/Dilithium/SLH-DSA。
set -uo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT" || exit 1

SUITE=${CERTTOOL_SUITE:-$ROOT/dist/pqc-certtool-test-suite-20261013-v2/pqc-certtool-test-suite-ubuntu20.04-amd64}
export CERTTOOL_BIN=${CERTTOOL_BIN:-$ROOT/.build/pqc-certtool}
export CERTTOOL_CONFIG_DIR=${CERTTOOL_CONFIG_DIR:-$SUITE/config}
export CERTTOOL_DATA_DIR=${CERTTOOL_DATA_DIR:-$SUITE/data}
export CERTTOOL_RESULTS_DIR=${CERTTOOL_RESULTS_DIR:-$ROOT/certtool-test-scripts/results/terminal-$(date +%Y%m%d-%H%M%S)}
export CERTTOOL_TRACE=1
mkdir -p "$CERTTOOL_RESULTS_DIR/logs"
MASTER_LOG=$CERTTOOL_RESULTS_DIR/run-all.log
: > "$MASTER_LOG"

PASS=0; FAIL=0
declare -a IDS RESULTS

say() { printf '%s\n' "$*" | tee -a "$MASTER_LOG"; }
record() { IDS+=("$1"); RESULTS+=("$2"); }

check_env() {
    [ -x "$CERTTOOL_BIN" ] || { say "证书工具不可执行：$CERTTOOL_BIN"; exit 1; }
    [ -d "$CERTTOOL_CONFIG_DIR" ] || { say "缺少配置目录：$CERTTOOL_CONFIG_DIR"; exit 1; }
}

run_case() {
    local id=$1 script=$2
    say ""
    say "########## $id ##########"
    say "\$ bash $script"
    bash "$script" 2>&1 | tee "$CERTTOOL_RESULTS_DIR/logs/$id.log" | tee -a "$MASTER_LOG"
    local rc=${PIPESTATUS[0]}
    if [ "$rc" -eq 0 ]; then
        say "########## $id PASS ##########"
        PASS=$((PASS + 1)); record "$id" PASS
    else
        say "########## $id FAIL (rc=$rc) ##########"
        FAIL=$((FAIL + 1)); record "$id" FAIL
    fi
}

run_case_glob() {
    local id=$1
    local -a files=(certtool-test-scripts/"$id "*.sh)
    if [ "${#files[@]}" -eq 0 ]; then
        say "########## $id SKIP（未找到脚本） ##########"
        record "$id" SKIP
        return
    fi
    run_case "$id" "${files[0]}"
}

run_supp_1_20() {
    local id=ZS-1-20
    local script="$ROOT/补充测试/ZS-1-20 END-1024 KEM用户证书链生成/run.sh"
    say ""
    say "########## $id ##########"
    say "\$ bash $script"
    bash "$script" 2>&1 | tee "$CERTTOOL_RESULTS_DIR/logs/$id.log" | tee -a "$MASTER_LOG"
    local rc=${PIPESTATUS[0]}
    local summary="$ROOT/补充测试/ZS-1-20 END-1024 KEM用户证书链生成/results/summary.txt"
    local concl=""
    [ -f "$summary" ] && concl=$(grep -m1 '^结论:' "$summary" | sed 's/^结论:[[:space:]]*//')
    if [ "$rc" -eq 0 ] && [ "$concl" = PASS ]; then
        say "########## $id PASS ##########"; PASS=$((PASS + 1)); record "$id" PASS
    else
        say "########## $id FAIL (rc=$rc, $concl) ##########"; FAIL=$((FAIL + 1)); record "$id" FAIL
    fi
    [ -f "$summary" ] && cp -f "$summary" "$CERTTOOL_RESULTS_DIR/$id-summary.txt" 2>/dev/null || true
}

run_perf() {
    local id=$1 template=$2 root_alg=$3 inter_alg=$4 leaf_alg=$5 name=$6
    say ""
    say "########## $id ##########"
    say "\$ bash certtool-test-scripts/local/perf-case.sh $id $template $root_alg $inter_alg $leaf_alg \"$name\""
    bash certtool-test-scripts/local/perf-case.sh "$id" "$template" "$root_alg" "$inter_alg" "$leaf_alg" "$name" \
        2>&1 | tee "$CERTTOOL_RESULTS_DIR/logs/$id.log" | tee -a "$MASTER_LOG"
    local rc=${PIPESTATUS[0]}
    if [ "$rc" -eq 0 ]; then
        say "########## $id PASS ##########"; PASS=$((PASS + 1)); record "$id" PASS
    else
        say "########## $id FAIL (rc=$rc) ##########"; FAIL=$((FAIL + 1)); record "$id" FAIL
    fi
}

say "================================================================"
say "证书工具全部测试用例（顺序执行）"
say "工具：$CERTTOOL_BIN"
say "配置：$CERTTOOL_CONFIG_DIR"
say "结果：$CERTTOOL_RESULTS_DIR"
say "时间：$(date '+%F %T')"
say "================================================================"

check_env

for id in ZS-1-{1..19}; do
    run_case_glob "$id"
done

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
for i in "${!IDS[@]}"; do
    say "$(printf '%-10s %s' "${IDS[$i]}" "${RESULTS[$i]}")"
done
say "结果目录：$CERTTOOL_RESULTS_DIR"
say "================================================================"

{
    echo "通过: $PASS  失败: $FAIL  共: ${#IDS[@]}"
    echo "结果目录: $CERTTOOL_RESULTS_DIR"
} > "$CERTTOOL_RESULTS_DIR/summary.txt"

[ "$FAIL" -eq 0 ]

#!/usr/bin/env bash
# 单类证书链生成性能用例：3 次 generate，记录平均/最小/最大耗时。
# 用法：perf-case.sh <ID> <模板> <根算法> <中间算法> <用户算法> <用例名>
set -euo pipefail
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$HERE/../lib.sh"

ID=$1
TEMPLATE=$2
ROOT_ALG=$3
INTER_ALG=$4
LEAF_ALG=$5
NAME=$6
init_case "$ID"
echo "[$ID] $NAME"
RUN_TS=${RUN_TS:-$(date +%Y%m%d-%H%M%S)}
CSV=$CASE_DIR/timings-$RUN_TS.csv
echo 'iteration,elapsed_ms' > "$CSV"
for n in 1 2 3; do
    case_config "$ID-$n" "$TEMPLATE" "$ROOT_ALG" "$INTER_ALG" "$LEAF_ALG" 1
    [ "${CERTTOOL_TRACE:-0}" = 1 ] && echo "\$ $CERTTOOL_BIN check -config $CONFIG_FILE"
    "$CERTTOOL_BIN" check -config "$CONFIG_FILE" > "$CASE_DIR/$ID-$n.check.json"
    [ "${CERTTOOL_TRACE:-0}" = 1 ] && echo "\$ $CERTTOOL_BIN generate -config $CONFIG_FILE"
    start=$(date +%s%N)
    "$CERTTOOL_BIN" generate -config "$CONFIG_FILE" > "$CASE_DIR/$ID-$n.generate.json"
    end=$(date +%s%N)
    [ "${CERTTOOL_TRACE:-0}" = 1 ] && echo "\$ $CERTTOOL_BIN verify -config $CONFIG_FILE"
    "$CERTTOOL_BIN" verify -config "$CONFIG_FILE" > "$CASE_DIR/$ID-$n.verify.json"
    python3 - "$CASE_DIR/$ID-$n.verify.json" <<'PY'
import json,sys
assert json.load(open(sys.argv[1]))['verified'] is True
PY
    assert_pem root.crt CERTIFICATE
    assert_pem inter1.crt CERTIFICATE
    assert_pem user.crt CERTIFICATE
    ms=$(( (end-start)/1000000 ))
    echo "$n,$ms" >> "$CSV"
    [ "${CERTTOOL_QUIET:-0}" = 1 ] || echo "第 $n 次 generate：${ms}ms，verify=true"
done
python3 - "$CSV" "$CASE_DIR/summary-$RUN_TS.txt" <<'PY'
import csv,sys,statistics
rows=list(csv.DictReader(open(sys.argv[1])))
ms=[int(r['elapsed_ms']) for r in rows]
assert len(ms)==3
with open(sys.argv[2],'w') as out:
    out.write(f'次数=3 成功=3 失败=0 平均={statistics.mean(ms):.1f}ms 最小={min(ms)}ms 最大={max(ms)}ms\n')
PY
cat "$CASE_DIR/summary-$RUN_TS.txt"
[ "${CERTTOOL_QUIET:-0}" = 1 ] || case_pass "3 次生成全部成功，证书链完整，耗时统计完成"

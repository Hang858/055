#!/usr/bin/env bash
# 顺序执行补充测试全部用例。
# 每个用例独立记录日志和结果；任一用例失败时最终退出码为 1。
set -u

DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
FAILED=0

for case_dir in "$DIR"/*/; do
    [ -f "$case_dir/run.sh" ] || continue
    name=$(basename "$case_dir")
    echo
    echo "########## $name ##########"
    if bash "$case_dir/run.sh"; then
        echo "########## $name: PASS ##########"
    else
        echo "########## $name: FAIL ##########"
        FAILED=1
    fi
done

echo
echo "汇总："
for summary in "$DIR"/*/results/summary.txt; do
    [ -f "$summary" ] || continue
    case_id=$(grep -m1 '^用例编号:' "$summary" | sed 's/^用例编号: *//')
    concl=$(grep -m1 '^结论:' "$summary" | sed 's/^结论: *//')
    counts=$(grep -m1 '^通过:' "$summary" | sed 's/^通过: *//')
    printf '  %-10s %-5s %s\n' "$case_id" "$concl" "$counts"
done

exit $FAILED

#!/usr/bin/env bash
# ZS-1-20 END-1024 KEM 用户证书链生成测试（一键运行）
#
# 对应《抗量子证书生成工具测试大纲》附录 B.1.8：
#   根证书、中间 CA 使用 ML-DSA-44 签发，用户证书使用 END-1024 公钥；
#   检查证书链验签、报告算法字段和 END-1024 私有 OID。
#
# 运行：bash "补充测试/ZS-1-20 END-1024 KEM用户证书链生成/run.sh"
set -uo pipefail

CASE_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
CASE_SCRIPT=$(readlink -f "${BASH_SOURCE[0]}")
source "$CASE_DIR/../lib.sh"

supp_reenter_netns "$@"
supp_init "ZS-1-20" "END-1024 KEM 用户证书链生成测试"

CERTTOOL=$WORK/bin/pqc-certtool
CERT_DIR=$WORK/certs
mkdir -p "$WORK/bin"

step "构建支持 END-1024 的证书工具（CGO_ENABLED=1）"
if (cd "$ROOT/pqcert/configurable" &&
    GOROOT="$GOROOT_KEMTLS" CGO_ENABLED=1 "$GO_KEMTLS" build -o "$CERTTOOL" .) \
    >"$LOG_DIR/build.log" 2>&1; then
    pass "pqc-certtool 编译成功"
else
    fail "pqc-certtool 编译失败，见 logs/build.log"
    supp_finish
    exit 1
fi
require_exec "$CERTTOOL"

step "算法列表包含 END-1024"
"$CERTTOOL" algorithms >"$RES_DIR/algorithms.json" 2>&1
check_grep "algorithms 输出含 END-1024" "$RES_DIR/algorithms.json" '"END-1024"'
check_grep "algorithms 输出含 ML-DSA-44" "$RES_DIR/algorithms.json" '"ML-DSA-44"'

step "生成 END-1024 证书链配置"
python3 - "$ROOT/pqcert/configurable/examples/end-1024.json" "$RES_DIR/config.json" "$CERT_DIR" <<'PY'
import json, sys
src, dst, out = sys.argv[1], sys.argv[2], sys.argv[3]
cfg = json.load(open(src, encoding='utf-8'))
cfg['output_dir'] = out
json.dump(cfg, open(dst, 'w', encoding='utf-8'), indent=2, ensure_ascii=False)
print('mode=%s output_dir=%s' % (cfg.get('mode'), out))
PY
check "配置文件已生成" test -s "$RES_DIR/config.json"

step "check：校验证书链配置"
if "$CERTTOOL" check -config "$RES_DIR/config.json" >"$LOG_DIR/check.json" 2>&1; then
    check_grep "check 返回 valid=true" "$LOG_DIR/check.json" '"valid": true'
else
    fail "check 执行失败，见 logs/check.json"
fi

step "generate：生成 END-1024 证书链"
rm -rf "$CERT_DIR"
if "$CERTTOOL" generate -config "$RES_DIR/config.json" >"$LOG_DIR/generate.json" 2>&1; then
    pass "generate 执行成功"
else
    fail "generate 执行失败，见 logs/generate.json"
fi
for f in root.crt intermediate.crt user.crt root.key intermediate.key user.key report.json; do
    check "生成 $f" test -s "$CERT_DIR/$f"
done
cp -f "$CERT_DIR/report.json" "$RES_DIR/report.json" 2>/dev/null || true

step "verify：验证 END-1024 证书链"
if "$CERTTOOL" verify -config "$RES_DIR/config.json" >"$RES_DIR/verify.json" 2>&1; then
    pass "verify 执行成功"
else
    fail "verify 执行失败，见 results/verify.json"
fi
check_grep "verify 返回 verified=true" "$RES_DIR/verify.json" '"verified": true'

step "核对证书链算法：根/中间 ML-DSA-44，用户 END-1024"
python3 - "$RES_DIR/verify.json" >"$RES_DIR/algorithms-check.txt" 2>&1 <<'PY'
import json, sys
data = json.load(open(sys.argv[1], encoding='utf-8'))
certs = {c['name']: c for c in data.get('certificates', [])}
expect = {'root': 'ML-DSA-44', 'intermediate': 'ML-DSA-44', 'user': 'END-1024'}
ok = True
for name, alg in expect.items():
    got = certs.get(name, {}).get('algorithm')
    print('%s: %s (expect %s)' % (name, got, alg))
    if got != alg:
        ok = False
print('verified:', data.get('verified'))
sys.exit(0 if ok and data.get('verified') is True else 1)
PY
check "报告算法字段符合预期" test $? -eq 0
check_grep "用户证书算法为 END-1024" "$RES_DIR/algorithms-check.txt" "user: END-1024 (expect END-1024)"

step "确认 END-1024 私有 OID 已写入用户证书"
openssl x509 -in "$CERT_DIR/user.crt" -noout -text >"$RES_DIR/user-cert.txt" 2>/dev/null || true
check_grep "用户证书 SPKI OID = 1.3.6.1.4.1.54321.32.1" \
    "$RES_DIR/user-cert.txt" "1.3.6.1.4.1.54321.32.1"
check_grep "根/中间证书签名为 ML-DSA-44（2.16.840.1.101.3.4.3.17）" \
    "$RES_DIR/user-cert.txt" "2.16.840.1.101.3.4.3.17"

step "证书链文件清单"
ls -l "$CERT_DIR" >"$RES_DIR/files.txt" 2>&1
cat "$RES_DIR/files.txt"
metric "cert_chain=root(ML-DSA-44) -> intermediate(ML-DSA-44) -> user(END-1024)"
metric "end1024_oid=1.3.6.1.4.1.54321.32.1"
metric "public_key=1027B ciphertext=832B shared_secret=32B"
metric "verify=verified:true"

supp_finish

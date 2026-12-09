#!/usr/bin/env bash
# Install END-1024 and the SM2END1024 group into a Go 1.22 patched-TLS GOROOT.
#
# 适用对象：已按 patches/README.md 打过 crypto/tls 抗量子补丁、具备
# src/crypto/tls/cfkem.go 的 Go 1.22.12 源码树（例如 .build/go）。
# Go 1.25 工具链使用 enable-end1024.sh 即可，不需要本脚本。
#
# 与 enable-end1024.sh 的差异：
#   1. 补齐 crypto/pq 的 Go 封装（Go 1.22 没有 crypto/mlkem，使用 stub）；
#   2. 把注册表裁剪为 placeholder + END-1024，避免依赖未链接的
#      BiT / PolarLAC C 源；
#   3. 同时安装 SM2END1024 混合组（cfkem_end1024.go）。
#
# Usage: ./enable-go122-end1024.sh /path/to/go1.22-patched
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
GOROOT_DIR=${1:?usage: $0 /path/to/go1.22-patched}
GOROOT_DIR=$(cd -- "$GOROOT_DIR" && pwd)
PQ="$GOROOT_DIR/src/crypto/pq"
TLSDIR="$GOROOT_DIR/src/crypto/tls"

[ -x "$GOROOT_DIR/bin/go" ] || { echo "missing $GOROOT_DIR/bin/go" >&2; exit 1; }
[ -f "$TLSDIR/cfkem.go" ] || {
    echo "missing $TLSDIR/cfkem.go: apply the crypto/tls PQ patches first" >&2
    exit 1
}
VER=$("$GOROOT_DIR/bin/go" env GOVERSION 2>/dev/null || true)
case "$VER" in
    go1.22*) ;;
    *) echo "warning: expected Go 1.22.x, got ${VER:-unknown}" >&2 ;;
esac

mkdir -p "$PQ/include"
for f in pq.go mlkem_stub.go pq_stub.go pq_placeholder.c include/pq_alg.h; do
    cp -f "$ROOT/packaging/tls-source/go122-pq/$f" "$PQ/$f"
done
cp -f "$ROOT/packaging/tls-source/go122-pq/pq_registry_end.c" "$PQ/pq_registry.c"
chmod 644 "$PQ"/*.go "$PQ"/*.c "$PQ"/include/*.h 2>/dev/null || true

# END-1024 C 实现 + 注册（幂等）
bash "$ROOT/packaging/tls-source/enable-end1024.sh" "$GOROOT_DIR" >/dev/null

# SM2 + END-1024 私有混合组（幂等）
bash "$ROOT/patches/apply-sm2-end1024.sh" "$GOROOT_DIR" >/dev/null

# 编译 std 包做一次快速校验（不产出文件）
( cd "$GOROOT_DIR/src" && GO111MODULE=off CGO_ENABLED=1 "$GOROOT_DIR/bin/go" build crypto/pq crypto/tls )

echo "END-1024 + SM2END1024 installed into $GOROOT_DIR"
echo "Build gateway with:"
echo "  cd $ROOT/gateway && GOROOT='$GOROOT_DIR' CGO_ENABLED=1 '$GOROOT_DIR/bin/go' build -o ../.build/pqc-gateway-end ."

#!/usr/bin/env bash
# Install the END-1024 C KEM into a patched-TLS GOROOT's crypto/pq registry.
#
# Usage: ./enable-end1024.sh [/path/to/go-kemtls]
# The GOROOT must already contain the project's generic C KEM registry
# (pq_alg.h / pq_registry.c) and the later AHS/heterogeneous TLS patches.
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
GOROOT=${1:-"$ROOT/.build/go-kemtls"}
PQ="$GOROOT/src/crypto/pq"
SRC="$ROOT/pqc"

[ -d "$PQ" ] || { echo "missing $PQ" >&2; exit 1; }
[ -f "$PQ/pq_registry.c" ] || { echo "missing $PQ/pq_registry.c" >&2; exit 1; }

# END-1024 C sources (no main.c/timecop.c).
for f in param.h keygen.h kem.h big_integer.h code.h fips202.h fixed_point.h \
         module_p.h mq_ntt.h mq_ntt_param.h ntru.h pke.h poly.h randombytes.h \
         big_integer.c code.c fips202.c fixed_point.c kem.c keygen.c module_p.c \
         mq_ntt.c ntru.c pke.c poly.c randombytes.c end1024.c; do
    cp "$SRC/$f" "$PQ/$f"
done

python3 - "$PQ/pq_registry.c" <<'PY'
import re, sys
path=sys.argv[1]
s=open(path,encoding='utf-8').read()
if 'pq_end1024' not in s:
    s=s.replace('extern const pq_alg pq_placeholder_kem;',
                'extern const pq_alg pq_placeholder_kem;\nextern const pq_alg pq_end1024;')
    start=s.index('static const pq_alg *const pq_builtin[] = {')
    end=s.index('};', start)
    s=s[:end] + '    &pq_end1024,\n' + s[end:]
    open(path,'w',encoding='utf-8').write(s)
    print('registered pq_end1024')
else:
    print('pq_end1024 already registered')
PY

echo "END-1024 installed into $PQ"
echo "Build with:"
echo "  GOROOT='$GOROOT' CGO_ENABLED=1 GOFLAGS='-buildvcs=false' '$GOROOT/bin/go' build ..."
echo "For a KEX test: KEMTLS_KEX_ALG=END-1024 KEMTLS_PROTOCOL_TYPE=11"
echo "For a KEM-cert test: KEMTLS_KEM_ALG=END-1024 KEMTLS_PROTOCOL_TYPE=21"
echo "Pure KEM auth (no CertificateVerify on KEM sides) requires:"
echo "  patch -p1 < packaging/tls-source/patches/pure-kem-auth.patch"

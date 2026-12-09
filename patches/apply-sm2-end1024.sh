#!/usr/bin/env bash
# Install the SM2+END-1024 private-use TLS group into a patched Go GOROOT.
# Usage: ./apply-sm2-end1024.sh /path/to/go-kemtls
set -euo pipefail
GOROOT_DIR=${1:?usage: $0 /path/to/go-kemtls}
TLSDIR="$GOROOT_DIR/src/crypto/tls"
[ -f "$TLSDIR/cfkem.go" ] || { echo "not found: $TLSDIR/cfkem.go" >&2; exit 1; }
cp "$(dirname "$0")/cfkem_end1024.go" "$TLSDIR/cfkem_end1024.go"
cp "$(dirname "$0")/cfkem_end1024_stub.go" "$TLSDIR/cfkem_end1024_stub.go"
python3 - "$TLSDIR/cfkem.go" <<'PY'
import io, sys
path = sys.argv[1]
s = io.open(path, encoding='utf-8').read()
if 'SM2END1024' in s:
    print('SM2END1024 already present')
    raise SystemExit(0)
old_group = 'SM2MLKEM1024   = CurveID(0xfe3d)'
assert old_group in s, 'SM2MLKEM1024 group not found; apply sm2-mlkem patch first'
s = s.replace(old_group, old_group + '\n\t// SM2 + END-1024: 256-bit domestic + PQ hybrid KEX.\n\tSM2END1024     = CurveID(0xfe3e)', 1)
old_case = 'case SM2MLKEM1024:\n\t\treturn hybrid.NewHybridScheme("SM2MLKEM1024", hybrid.SM2KEM(), mlkem1024.Scheme())'
assert old_case in s, 'SM2MLKEM1024 case not found'
s = s.replace(old_case, old_case + '\n\tcase SM2END1024:\n\t\treturn newSM2END1024Scheme()', 1)
io.open(path, 'w', encoding='utf-8').write(s)
print('installed SM2END1024 into', path)
PY

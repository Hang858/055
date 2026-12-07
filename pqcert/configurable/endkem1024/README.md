# END-1024 KEM adapter

This package adapts the C reference implementation of END KEM (NTRU-based
research KEM) from:

https://github.com/Icarid-Liu/Explore_NTRU_Decryption

to the `github.com/cloudflare/circl/kem.Scheme` interface used by
`pqc-certtool`.

## Parameters

- public key: 1027 bytes
- ciphertext: 832 bytes
- shared secret: 32 bytes
- private key: 8195 bytes

The custom private-key encoding is:

```text
h[1027] || f[1024] || g[1024] || F[1024] || G[1024] || k[1024] || w[2048]
```

`h` is the public key; `w` is kept because END decapsulation needs it.

## Correctness fix

The upstream reference implementation stores the squared norms used by the
decoder in `int16_t`. With 1024 coefficients this overflows and makes roughly
5% of valid ciphertexts decrypt to a different shared secret. Both
`poly_norm2_int8` and `poly_norm2` are changed to 32-bit accumulation in this
copy; `TestRepeatedRoundTrip` guards against a regression.

## X.509 algorithm identifier

END KEM has no IETF/NIST X.509 OID. This project uses the private OID:

```text
END-1024: 1.3.6.1.4.1.54321.32.1
```

Certificates using this OID are project-private and must be verified with
`pqc-certtool` (or another implementation configured with the same OID); they
are not expected to be understood by generic OpenSSL installations.

## Build modes

- `CGO_ENABLED=1`: END-1024 is registered and available.
- `CGO_ENABLED=0`: the adapter is omitted; the rest of the certificate tool
  remains pure Go and the existing ML-KEM/SM2/RSA flows are unchanged.

END-1024 is only used for leaf KEM keys. Root and intermediate CAs must use a
signature algorithm (ML-DSA or SLH-DSA).

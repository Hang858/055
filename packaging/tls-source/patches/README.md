# TLS 补丁说明

## serverkeygen-transcript-length.patch

对应论文第 3.3 节的 1.5-RTT 流程优化（`QuantumSupportServerKeyGen`）。

修改两处：

1. 客户端发送 `pqClientKeyExchange` 时使用 `hs.transcript`，把该消息纳入 TLS 1.3 握手摘要；
2. 服务端读取时使用 `hs.transcript`，并在切片前校验内层类型/长度，避免畸形报文触发 panic。

应用方式：解压 `go-kemtls-min.tgz` 后，在 Go 源码根目录执行：

```bash
patch -p1 < serverkeygen-transcript-length.patch
```

然后重新编译客户端/服务端。

## slhdsa-tls-handshake.patch

对应 2026-11-16 的 SLH-DSA TLS 握手接入：

- `crypto/tls` 增加 Dilithium3/5 和六档 SLH-DSA 私有 SignatureScheme；
- 服务端 CertificateVerify 按 `Config.KEMTLSSigAlg/KEMTLSSigKey` 签名；
- 客户端按 CertificateVerify 算法和证书 `.1.3` 扩展验签；
- `crypto/myx509` 增加算法扩展读取、通用 sign/verify。

该补丁只覆盖 Go 源码文件；patched 工具链还需要 vendored CIRCL 的
`sign/slhdsa`、`sign/dilithium/mode5`、`x/crypto/sha3`，这些已经打进
`.build/go-kemtls-min.tgz`。

应用方式：

```bash
patch -p1 < slhdsa-tls-handshake.patch
```

## kem-registry-tls.patch

对应 2026-11-20 的 C 算法注册机制接入：

- 新增 `src/crypto/pq/`：C ABI `pq_alg.h`、注册表、占位符，以及 cgo Go 包装；
- `crypto/myx509`：读取证书 `.1.4` 的 KEM 算法 OID，按 `pq.Lookup` 封装/解封装；
  没有 `.1.4` 时保持 Kyber768 旧行为；
- `crypto/tls`：增加 `Config.KEMTLSKEMAlg/KEMTLSKEMKey`，KEM 证书路径按配置选择算法；
  解封装/封装错误不再忽略，改为告警并终止；
- 客户端 `type 252` 的密文长度改为按实际头解析，不再写死 Kyber768 长度；
- 将两段 KEM SS 绑定到 client Finished（`kemFinishedHash`），错误 KEM 私钥会被拒绝。

应用前提：

1. 先应用 `slhdsa-tls-handshake.patch`（或使用已包含它的工具链）；
2. 构建时需要 `CGO_ENABLED=1` 和 C 编译器，因为 `crypto/pq` 通过 cgo 调用 C 注册表；
3. `src/crypto/pq/` 中的 `BiT`/`KEM-TEMPLATE` 是占位描述符，真实算法到位后替换
   `pq_bit_placeholder.c`/新增 C 适配器，不需要改 TLS 层。

应用方式：

```bash
patch -p1 < kem-registry-tls.patch
```

安全边界：该补丁让 KEM 证书路径可以按注册表选择算法，并把 KEM SS 绑定到 client Finished。
KEM SS 进入应用密钥调度由后续的 `kem-key-schedule.patch` 完成；即使应用补丁后，
KEM 证书模式仍是“ECDHE 握手 + KEM 认证/密钥绑定”，不是完整的 KEMTLS。

## protocol-mode-negotiation.patch

对应 2026-11-20 的协议类型协商：

- ClientHello 增加 `0xFFF3` 支持列表扩展，首项为首选；
- `Config.ProtocolTypes` + `Config.ModeCompatibilityFlag`，语义与论文
  `modeCompatibilityFlag` 对齐；旧 `ProtocolTypeStrict` 保留兼容；
- 服务端按客户端优先级选共同类型，强制模式只接受本端首选或 `ClassicAKE`，
  交集为空则 `handshake_failure`；客户端校验选择必须来自自己通告的列表；
- 补齐 12/20/22/23 组合；HRR 选择客户端尚未发送 key_share 的经典曲线，
  ServerHello/HRR 携带完整组合编号；
- 服务端能力判断会使用 `signature_algorithms_cert`，客户端未声明 PQ 证书
  验签算法时不选 PQ 签名认证。

应用顺序：

```bash
patch -p1 < slhdsa-tls-handshake.patch
patch -p1 < kem-registry-tls.patch
patch -p1 < protocol-mode-negotiation.patch
```

测试矩阵与边界见 `docs/协议类型协商-20261120.md`。


## kem-key-schedule.patch

对应 2026-11-20 的 KEM 密钥调度接入（阶段 2）：

- `crypto/internal/fips140/tls13` 增加 `MasterSecret.WithKEMSecret`；
- KEM 证书模式在拿到 `ssServer`/`ssClient` 后，把
  `HKDF-Extract(salt=master, IKM=ssServer||ssClient)` 作为新的 master；
- 应用流量密钥、exporter、resumption secret 改为从新 master 派生；
- 服务端在 type 252 发送之后才安装应用写密钥；客户端收到 252 后才安装应用读密钥；
- `kemFinishedHash` 保留，Finished 仍绑定两段 KEM 秘密。

应用顺序：

```bash
patch -p1 < slhdsa-tls-handshake.patch
patch -p1 < kem-registry-tls.patch
patch -p1 < protocol-mode-negotiation.patch
patch -p1 < kem-key-schedule.patch
```

边界：握手流量密钥仍来自 ECDHE；未实现纯 KEM、0.5-RTT 数据和 KEM 证书链 PQ 验签。
详见 `docs/KEM密钥调度-20261120.md`。

## pq-certificate-chain.patch

对应 2026-11-20 的证书链 PQ 验签：

- 新增 `CertificateSigningInput`（CSI），覆盖除 `.1.2` 外的全部证书字段和扩展；
- `VerifyQuantumSignature` 改为验证 CSI，并支持按证书 `.1.3` 选择算法；
- 新增 `VerifyCertificateChainPQ`，从叶子向根验证，根从 `PQRoots` 取；
- `Config` 新增 `PQRoots`、`RequirePQCertificateChain`（默认关闭）；
- 客户端和服务端分别在证书验证阶段调用 PQ 链验证；
- `pqcertlab` 生成双签名证书，支持 `-bad-pq` 负例。

应用顺序：

```bash
patch -p1 < slhdsa-tls-handshake.patch
patch -p1 < kem-registry-tls.patch
patch -p1 < protocol-mode-negotiation.patch
patch -p1 < kem-key-schedule.patch
patch -p1 < pq-certificate-chain.patch
```

测试与边界见 `docs/证书链PQ验签-20261120.md`。

## heterogeneous-auth.patch

对应 2026-11-20 的双维度认证与异构握手：

- 新增 `0xFFF4` auth_modes 扩展，ClientHello 携带 client_auth/server_auth，
  ServerHello 回显；
- `Config` 增加 `ClientAuthMode`/`ServerAuthMode`，0 表示按 ProtocolType 推导；
- 服务端按服务端认证过滤候选类型，并检查自身能否接受客户端认证；
- KEM 方向按侧拆分：`server_auth=KEM` 时客户端向服务端证书封装，
  `client_auth=KEM` 时服务端向客户端证书封装并发 type 252；
- `kemFinishedHash`、应用密钥派生支持只有一段 KEM 秘密的异构模式；
- 支持 Sig-Sig、KEM-KEM、Sig-KEM、KEM-Sig 四种组合。

应用顺序：

```bash
patch -p1 < slhdsa-tls-handshake.patch
patch -p1 < kem-registry-tls.patch
patch -p1 < protocol-mode-negotiation.patch
patch -p1 < kem-key-schedule.patch
patch -p1 < pq-certificate-chain.patch
patch -p1 < heterogeneous-auth.patch
```

边界：仍是单阶段密钥调度，未实现 FA-TLS 的 AHS 和独立 KEMEncapsulation 消息。
详见 `docs/双向异构认证-20261120.md`。

## ahs-key-schedule.patch

对应 2026-11-20 的 AHS 两阶段认证握手：

- `crypto/internal/fips140/tls13` 增加
  `AuthenticatedHandshakeSecret`，从初始 HS + KEM 认证秘密派生 AHS；
- KEM 认证模式（Sig-KEM/KEM-Sig/KEM-KEM）在认证完成后安装 AHS 握手密钥；
- 客户端 Finished 先发、服务器 Finished 后发，两者都在 AHS 下；
- 应用密钥、exporter、resumption 从 AHS.MasterSecret 派生；
- Sig-Sig/ClassicAKE 保持原 TLS 1.3 顺序。

应用顺序：

```bash
patch -p1 < slhdsa-tls-handshake.patch
patch -p1 < kem-registry-tls.patch
patch -p1 < protocol-mode-negotiation.patch
patch -p1 < kem-key-schedule.patch
patch -p1 < pq-certificate-chain.patch
patch -p1 < heterogeneous-auth.patch
patch -p1 < ahs-key-schedule.patch
```

边界：KEM 密文仍复用 Certificate/type 252，未改成独立 KEMEncapsulation 消息。
详见 `docs/AHS两阶段密钥调度-20261120.md`。

## kem-encapsulation-message.patch

对应 2026-11-20 的独立 KEMEncapsulation 消息：

- 新增私有握手消息类型 251，消息体只放 KEM 密文；
- 客户端 `server_auth=KEM` 时在证书前发送 KEMEncapsulation；
- 服务端 `client_auth=KEM` 时在读完客户端证书/CV 后发送 KEMEncapsulation；
- `certificateMsgTLS13` 删除 `persistentCiphertextKEM` 字段；
- 删除旧的 type 252；
- 消息进入 transcript，参与 AHS 派生。

应用顺序：

```bash
patch -p1 < slhdsa-tls-handshake.patch
patch -p1 < kem-registry-tls.patch
patch -p1 < protocol-mode-negotiation.patch
patch -p1 < kem-key-schedule.patch
patch -p1 < pq-certificate-chain.patch
patch -p1 < heterogeneous-auth.patch
patch -p1 < ahs-key-schedule.patch
patch -p1 < kem-encapsulation-message.patch
```

与阶段 4/5a 的旧 wire format 不兼容。详见
`docs/KEMEncapsulation消息-20261120.md`。

## mlkem-adaptation.patch

对应 2026-11-22 的 ML-KEM 适配：

- `crypto/pq` 增加 Go 标准库 ML-KEM-768/1024 后端；
- `pqc` 模块同步注册 ML-KEM，`Lookup/All/ByOID` 同时覆盖 C 算法和 Go 后端；
- `crypto/tls` 增加 `Config.KEMTLSKEXAlg`，新增 `pq_kex.go` 统一 Kyber/ML-KEM
  的 keygen/encaps/decaps；
- 混合 KEX 和 ServerKeyGen 不再硬编码 CIRCL Kyber768；
- KEM 证书通过 `.1.4` OID 选择 ML-KEM。

应用顺序：在 `kem-encapsulation-message.patch` 之后追加：

```bash
patch -p1 < mlkem-adaptation.patch
```

`pqc` 模块的 Go 后端随源码提交；GOROOT 侧的 `crypto/pq` 修改在补丁里。
详见 `docs/ML-KEM适配与矩阵-20261122.md`。

## light-lattice-integration.patch

对应 2026-11-22 的 BiT/PolarLAC 接入：

- 新增 `pqc/vendor/`（BiT v2.1、PolarLAC v1.0 源码）和 `build.sh`；
- `pqc/lightlattice.c` 用 dlopen + 独立 `.so` 适配 `sig_*`/`kem_*`，
  注册 `BiT-128/256/512` 和 `POLARLAC-*` 描述符；
- `crypto/pq` 注册这些描述符，签名算法允许没有 `pub_from_sk`；
- `crypto/tls` 增加 BiT 私有签名码点 0xFE30–0xFE32；
- `myx509` 增加 BiT OID、签名/验签 fallback 到 `crypto/pq`；
- 新增 `pqc/cmd/lightcert` 生成 BiT/PolarLAC 证书。

应用顺序：在 `mlkem-adaptation.patch` 之后：

```bash
patch -p1 < light-lattice-integration.patch
```

运行时需要：

```bash
cd pqc/vendor && ./build.sh
export LIGHTLATTICE_LIBDIR=$PWD/lib
```

详见 `docs/light-lattice集成-20261122.md`。

## pure-kem-auth.patch

对应 2026-12-04 的纯 KEM 认证修改：

- `server_auth=KEM` 时服务端不再构造/发送 `CertificateVerify`；
- 客户端收到 KEM 服务端证书后直接做 KEM 封装，不再读取/校验
  服务端 `CertificateVerify`；
- `client_auth=KEM` 时客户端不再构造/发送 `CertificateVerify`，服务端
  读完客户端证书后直接向证书 KEM 公钥封装；
- 混合模式按侧处理：`Sig-KEM` 只在客户端签名侧保留 `CertificateVerify`，
  `KEM-Sig` 只在服务端签名侧保留；
- KEM 认证侧仍保留 `Certificate` 消息和证书链验签；CA 对 KEM 公钥的签名
  仍然是身份绑定的一部分；
- KEM 认证侧可只提供证书链、不提供叶证书签名私钥：服务端 `pickCertificate`
  在 server_auth=KEM 时跳过签名算法选择，客户端在 client_auth=KEM 时直接
  使用配置中的 KEM 证书。测试程序用 `KEMTLS_CERT_NO_KEY=1` 验证了这一点。

应用顺序：在 `light-lattice-integration.patch` 之后追加：

```bash
patch -p1 < pure-kem-auth.patch
```

边界：该补丁移除 KEM 认证侧的 `CertificateVerify`，并允许 KEM 侧不加载
叶证书签名私钥；但当前测试证书仍是带 KEM 私有扩展的混合证书，SPKI 为
RSA。TLS 的 KEM 公钥提取仍依赖 `.1.0` 私有扩展，尚未接入纯 END SPKI
证书，证书载体完全去掉 RSA 仍需单独实现。KEM 证书链的 CA 签名仍按现有
`myx509` 逻辑验证。该改动改变了 KEM 模式的握手消息序列，不能与未应用
本补丁的旧 KEM 客户端/服务端互操作。

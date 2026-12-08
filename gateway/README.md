# TLS 安全网关：SM2 + ML-DSA 双向认证

网关支持 TLS 1.3 服务端双签身份认证和双向认证。`sm2-mldsa-44`使用 SM2 与标准 ML-DSA-44；`sm2-mldsa-87`使用 SM2 与标准 ML-DSA-87。客户端在`signature_algorithms`中声明项目私有码点`0xfea0`或`0xfea1`。网关发送同一份 TLS `CertificateVerify` 输入上的两份签名；客户端逐级验证证书链的 SM2 和 ML-DSA 签名，并同时验证握手双签。启用`client_ca`后，网关对客户端执行同样的双签验证。任一验证失败即终止连接。

## 准备证书

用`pqcert/configurable/examples/tls-sm2-mldsa44.json`或`tls-sm2-mldsa87.json`生成证书。修改`output_dir`和`server`叶子证书的`dns_names`或`ip_addresses`，然后运行：

```sh
pqc-certtool check -config tls-certs.json
pqc-certtool generate -config tls-certs.json
pqc-certtool verify -config tls-certs.json
```

把`server.crt`、`server.key`、`server.pq.key`和`root.crt`放到网关指定目录。只验证服务端时，客户端只需要`root.crt`；启用双向认证后，客户端还需要自己的`client.crt`、`client.key`和`client.pq.key`。如果使用中间 CA，网关配置中的`intermediates`须按根到叶顺序填写中间证书；网关发给客户端时会改为 TLS 要求的叶到根顺序。服务端私钥只放在网关，客户端私钥只放在客户端。

## 配置和运行

参考`examples/hybrid-44.json`或`examples/hybrid-87.json`修改`listen`、`upstream`、证书路径和`server_name`。证书路径相对配置文件所在目录解析。`server_name`必须出现在服务端证书的 SAN 中。`auth`和`kex`分别配置身份认证与密钥交换；128 档样例使用 SM2MLKEM512，256 档样例使用 SM2MLKEM1024。ML-KEM 后端遵循 FIPS 203；SM2 混合组使用私有码点 0xfe3c/0xfe3d，需要本项目的客户端配套支持。

国密 + END-1024 使用私有混合组`SM2END1024`（码点 0xfe3e，CH/SH key_share 为 1092/961 字节）。Go 1.22 工具链需先执行`packaging/tls-source/enable-go122-end1024.sh <GOROOT>`安装 END-1024 C 注册表和该混合组，再以`CGO_ENABLED=1`重新编译网关：

```sh
./packaging/tls-source/enable-go122-end1024.sh .build/go
( cd gateway && GOROOT="$PWD/../.build/go" CGO_ENABLED=1 "$GOROOT/bin/go" build -o ../.build/pqc-gateway . )
pqc-gateway probe -url https://127.0.0.1:8443/ -ca root.crt -auth sm2-mldsa-87 -kex SM2END1024 -server-name gateway.factory.local
```

`probe`用于单次连通性验证；`bench`使用同一套证书和握手配置重复建连并输出
平均/中位/最小/最大/P90/P95/P99 时延，适合补充测试的性能采样：

```sh
pqc-gateway bench -url https://127.0.0.1:8443/ -ca root.crt \
  -auth sm2-mldsa-87 -kex SM2END1024 -server-name gateway.factory.local \
  -n 200 -warmup 5 -samples
```

```sh
pqc-gateway check -config gateway-hybrid.json
pqc-gateway serve -config gateway-hybrid.json
```

在客户端使用同一补丁工具链构建的`pqc-gateway`程序执行：

```sh
pqc-gateway probe -url https://gateway.factory.local:8443/ -ca root.crt -auth sm2-mldsa-44 -kex SM2MLKEM512
```

访问地址是 IP 时，加`-server-name gateway.factory.local`；若证书只含 IP SAN，可把该参数设为证书中的 IP。probe 成功后输出实际协商的密钥交换组，并报告已验证的签名档位。使用 256 档时把`-auth`改成`sm2-mldsa-87`，`-kex`改成`SM2MLKEM1024`。旧 Kyber 组仍可在配置中显式选择；切换时网关和客户端必须使用同一组。

在混合认证配置中填写`client_ca`会要求客户端提供同档位的 SM2+ML-DSA 双签证书。probe 加`-cert`、`-key`、`-pq-key`；客户端证书由另一根 CA 签发时加`-client-ca`。缺少客户端证书或任一签名验证失败，网关拒绝连接。

传统 ECDSA 配置仍可使用：不设置`auth`或设为`ecdsa`，并使用原有`cert`、`key`和`client_ca`字段。传统兼容服务可运行在独立端口；混合认证端口不回退到传统认证。混合认证禁用 TLS 会话票据，避免恢复会话绕过证书与双签检查。

网关及 probe 均须使用按[补丁说明](../patches/README.md)构建的 Go 1.22.12 工具链编译。项目私有码点及 SM2 混合证书扩展不是通用浏览器格式。二进制运行包位于`dist/pqc-gateway-hybrid-mlkem-ubuntu20.04-amd64-20261013.zip`，不含应用源码。

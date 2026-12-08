# 补充测试

本目录用于补充测试大纲新增用例的可执行证据：**一个用例一个目录，目录内的
`run.sh` 一键完成构建、执行、断言和结果落盘**，运行日志写入 `logs/`，结果写入
`results/`。

| 目录 | 用例编号 | 对应大纲 | 关键内容 |
|---|---|---|---|
| `ZS-1-20 END-1024 KEM用户证书链生成/` | ZS-1-20 | 抗量子证书生成工具测试大纲 B.1.8 | END-1024 用户证书链生成、验签、私有 OID 写入 |
| `TLS-1-14 SLH-DSA证书认证/` | TLS-1-14 | 协议源码库测试大纲 B.1.9 | SLH-DSA-SHA2-128s 双向认证、0xfe10、7856 B 签名、缺私钥负向 |
| `TLS-1-15 X25519与END-1024混合密钥交换/` | TLS-1-15 | 协议源码库测试大纲 B.1.10 | X25519+END-1024 四种认证组合、KEMEncapsulation 832 B、key_share=X25519 |
| `TLS-1-16 SM2与END-1024混合密钥交换/` | TLS-1-16 | 协议源码库测试大纲 B.1.11 | SM2END1024 标准 key_share 1092/961 B、双签认证、200 次时延 |

## 运行方法

单个用例：

```bash
bash "补充测试/ZS-1-20 END-1024 KEM用户证书链生成/run.sh"
bash "补充测试/TLS-1-14 SLH-DSA证书认证/run.sh"
bash "补充测试/TLS-1-15 X25519与END-1024混合密钥交换/run.sh"
bash "补充测试/TLS-1-16 SM2与END-1024混合密钥交换/run.sh"
```

全部用例：

```bash
bash 补充测试/run_all.sh
```

每个用例的退出码为 0 表示全部断言通过；`results/summary.txt` 给出结论与统计，
`logs/run-*.log` 保存完整运行输出。

## 前置条件

用例复用仓库已构建的补丁工具链和依赖，执行前需满足：

1. **Go 1.25.1 补丁工具链** `.build/go-kemtls`：已按 `packaging/tls-source/patches/`
   打补丁，并执行过 `packaging/tls-source/enable-end1024.sh .build/go-kemtls`。
2. **Go 1.22.12 补丁工具链** `.build/go`：已按 `patches/README.md` 打过
   `crypto/tls` 抗量子补丁并带有 `crypto/tls/cfkem.go`；用例会自动调用
   `packaging/tls-source/enable-go122-end1024.sh` 安装 `crypto/pq` 与 `SM2END1024`。
3. `CGO_ENABLED=1` 的 C 编译环境、`python3`、`openssl`、`ss`、`unshare`。
4. 首次构建 Go 模块依赖时可访问模块代理；离线环境下需已有
   `.build/gopath-pq` 模块缓存。

> `run.sh` 会自动进入 user+network namespace（`unshare -rn`）以获得抓包所需的
> `CAP_NET_RAW`；若环境不支持，则跳过抓包断言并在结果中标记 `SKIP`。

## 目录约定

```text
补充测试/
├── README.md
├── lib.sh                  # 公共函数：日志、断言、抓包、结果汇总
├── run_all.sh              # 顺序执行全部用例
└── <用例编号 名称>/
    ├── run.sh              # 一键运行脚本
    ├── logs/               # run-*.log、服务端/客户端/抓包日志
    └── results/            # summary.txt、指标、pcap、证书与报告
```

`logs/` 与 `results/` 为运行产物，已加入 `.gitignore`，不进入公开代码库；
需要归档时整目录打包即可。

## 说明与边界

- END-1024 是研究型 NTRU 类 KEM，没有 IETF/NIST 标准，TLS group 码点
  `0xfe3e` 与证书 OID `1.3.6.1.4.1.54321.32.1` 均为项目私有值，不能与标准
  TLS 栈/通用 OpenSSL 直接互通。
- TLS-1-15 采用项目 KEMTLS 扩展：X25519 作为经典 key_share，END-1024 的
  公钥/密文通过 KEMEncapsulation 消息承载；KEM 认证侧不发送
  `CertificateVerify`，这是本项目纯 KEM 认证的预期行为。
- TLS-1-16 采用标准 TLS 1.3 key_share 承载 SM2+END-1024 混合公钥/密文，
  `CH=1092 B`、`SH=961 B`；网关身份认证为 SM2+ML-DSA-87 双签，与
  key_share 混合组相互独立。

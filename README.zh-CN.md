# 证书工具箱 Certificate Toolkit

[![tests](https://github.com/4625tracker/CSRG-GUI/actions/workflows/tests.yml/badge.svg)](https://github.com/4625tracker/CSRG-GUI/actions/workflows/tests.yml)

一个专注做两件事的小工具：**带正确 EKU / SAN 地生成 CSR**，以及
**把 CA 签发的证书和你的私钥重新合并**成 PFX 或合并 PEM。

单个文件夹即用，不需要安装、不需要编译，除了 PowerShell 本身没有其它依赖。

[English](README.md) · [使用说明 (详细中文手册)](使用说明.txt)

---

## 为什么需要它

在 Windows 上签发一张证书，要跨过两个很容易踩坑的步骤：

1. `certreq -new` 会把私钥写进 **密钥容器 (key container)** —— 但那一刻还没有
   证书，所以私钥是"孤立"的。容器名是自动生成的 `tq-<GUID>`，没有任何地方
   记录它属于哪一次 CSR。
2. CA 返回的 `.cer` 里**只有公钥**。必须把它和那把藏起来的私钥合并，
   IIS / nginx / mTLS 客户端才能用。

本工具把两步都做了，并且能通过**比较公钥**的方式，在本机所有容器里把那把
孤立私钥重新认回来 —— 哪怕 CSR 是几周前生成的。

## 功能

- **多 EKU 的 CSR** —— 使用真正能被 `certreq` 接受的写法
  （`[EnhancedKeyUsageExtension]` + 每行一个 `OID=`）。逗号拼接、重复行都会被拒。
- **SAN** —— 支持 `dns` / `ipaddress` / `email` / `upn` / `URL`，
  其中 UPN 用 `otherName` 写法；全部手写 DER 编码，各平台行为一致。
- **两种 CSR 后端**
  - `certreq`（Windows 默认）—— 私钥留在本机密钥容器。
  - `.NET`（**可移植模式**）—— 进程内生成密钥并写成 `<名字>-key.pem`，
    完全不碰任何证书存储。

  > `certreq` 的请求文件格式写不出 `KeyUsage`，所以勾了密钥用法时会自动切到
  > `.NET` 后端，并把私钥一并写成文件 —— 否则私钥留在容器里、证书却少一个扩展。
- **续期（新）** —— 拿已签发的 `.cer` / `.pfx` 直接反解主题、SAN、EKU、
  密钥长度和签名哈希，一键回填申请表单或直接生成续期 CSR。
  证书本身就是申请信息的存档，续期不该靠手抄。
- **批量续期（新）** —— 指一个文件夹，一次把里面所有证书都续掉：

  ```powershell
  pwsh ./csrtool.ps1 renew-batch ./certs -Out ./renewed
  ```

  按指纹去重（同一张证书的 `.cer` 和 `.pfx` 只续一次）、跳过私钥文件、
  单个坏证书只记一行失败而不中断整批、同名证书自动加序号，
  最后输出 `renew-report.csv` 存档。`-DryRun` 只看计划不落盘。
  目录里有 PFX 时，图形界面会先问一次密码（命令行用 `-Password`）。
  图形界面里走菜单 **工具 → 批量续期 (整个文件夹)…**。
- **密钥用法 (KeyUsage)（新）** —— 除了 EKU，还能在 CSR 里直接带上
  `2.5.29.15`：数字签名 / 不可否认 / 密钥加密 / 数据加密 / 密钥协商 /
  签发证书 / CRL 签名 / 只加密 / 只解密。不选就不带该扩展（交给签发方决定）。
  典型组合：TLS 服务器 = 数字签名 + 密钥加密；客户端认证 = 数字签名。
  `keyAgreement` 必须搭配「密钥协商」才符合 RFC 5280，
  工具会自动补齐并拒绝 `encipherOnly` / `decipherOnly` 单独出现。
- **用途随密钥类型变灰（新）** —— 选了 ECDSA / 后量子后, 智能卡登录、keyEncipherment 这类与密钥类型不兼容的用途会自动置灰并取消勾选; 命令行传了会直接报错。
- **密钥类型（新）** —— 除 RSA 外还能选 ECDSA（P-256 / P-384 / P-521）、ML-DSA、SLH-DSA 与复合算法；-KeyType / -Curve / -Pqc 指定，非 RSA 自动改用 .NET 后端并写出 PKCS#8 私钥。
- **合并 / 拆解**
  - 证书 + 本机私钥 → PFX
  - 证书 + 私钥文件 → PFX
  - 证书 + 私钥文件 → 合并 PEM（给 nginx / apache）
  - PFX → 证书 PEM + 私钥 PEM（+ 可选 DER）
- **孤立私钥找回** —— 扫描 CSP 密钥容器并按公钥匹配。
- **PFX 的私钥仍然可再导出** —— Windows 下使用命名的 `PROV_RSA_AES` CSP 容器；
  这是在 .NET Framework 上让 PFX 往返之后私钥还能导出的唯一可靠做法。
- **中英双语界面** —— 菜单里直接切换，窗口立即重建。
- **真正做校验** —— X.500 长度上限、DN 禁用字符、国家代码与邮箱格式、
  SAN 与 IP 解析。

## 兼容性

| 组件 | Windows | Linux | macOS |
|---|---|---|---|
| `CertToolkit.ps1`（图形界面） | ✅ PS 5.1、PS 7+ | —（无 WinForms） | — |
| `csrtool.ps1`（命令行） | ✅ PS 5.1、PS 7+ | ✅ PS 7+ | ✅ PS 7+ |
| certreq 后端 | ✅ 仅 Windows | — | — |
| 可移植（`.NET`）后端 | ✅ | ✅ | ✅ |
| 证书存储 / 密钥容器 | ✅ 仅 Windows | — | — |

最低版本：**Windows PowerShell 5.1**（需要 .NET Framework 4.7.2+ 以提供
`CertificateRequest`）或 **PowerShell 7.0+**。
**不需要** Python、不需要 OpenSSL、命令行版本也不依赖 `certreq`。

## 快速开始

### 图形界面（Windows）

```bat
启动证书工具箱.bat
```

或者：

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File .\CertToolkit.ps1
```

两个标签页：**生成 CSR** 与 **合并 / 拆解**。
「生成 CSR」页上另有一组 **密钥用法 (KeyUsage)** 复选框，默认全不勾；
勾上就会把 `2.5.29.15` 写进 CSR（这时会自动切到 `.NET` 后端并生成私钥文件，
因为 `certreq` 的请求格式表达不了这个扩展）。
「生成 CSR」页上还有一个 **从证书回填 (续期)** 按钮：选一张已签发的
`.cer` / `.pfx`（PFX 会让你输密码），它会把主题、SAN、EKU、密钥用法、
密钥长度和哈希自动填进表单，然后照常点「生成 CSR」即可 —— 续期**默认换新私钥**，
要用回旧私钥就走「合并 / 拆解」页。
窗口顶部菜单还有 **工具 → 批量续期 (整个文件夹)…**：选源目录和输出目录，
它会把目录里每张证书都续成一份 CSR（进度写左下角日志，结果另存一份
`renew-report.csv`）。
顶部菜单可以切换 中文 / English，窗口会立即重建。

### 命令行（任意平台）

```bash
chmod +x ./start-cert-toolkit.sh   # 只需一次
./start-cert-toolkit.sh
```

或者直接调用：

```powershell
pwsh ./csrtool.ps1                      # 交互菜单
pwsh ./csrtool.ps1 --help
```

## 命令行参考

| 命令 | 作用 |
|---|---|
| `new-csr` | 生成 CSR，并（可选）导出私钥 |
| `renew` | 从已签发证书反解申请信息，直接生成续期 CSR |
| `renew-batch` | 整个文件夹一次续期，输出 `renew-report.csv` |
| `merge-pfx` | 证书 + 私钥 → PFX |
| `merge-pem` | 证书 + 私钥 → 合并 PEM |
| `split-pfx` | PFX → 证书 PEM + 私钥 PEM |
| `info` | 显示证书详情 |
| `verify` | 验证私钥与证书是否匹配 |
| `export-key` | 导出证书对应的私钥 |
| `scan-keys` | 列出本机密钥容器（仅 Windows） |
| `serve` | 交互菜单（无参数时的默认行为） |

通用选项：`-Language zh|en`、`-Help`、`-Version`、`-Force`。
`new-csr` / `renew` 还接受 `-KeyUsage`（逗号分隔的位名，或 `none` 表示不带该扩展）。

### 示例

```powershell
# mTLS 客户端证书, 私钥写成文件 (可移植, 任何系统都行)
pwsh ./csrtool.ps1 new-csr -CN NAS-Monitor-I -KeyOut ./nas-monitor.key -Out ./nas-monitor.req

# 服务器证书带 SAN, 私钥留在 Windows 密钥容器
pwsh ./csrtool.ps1 new-csr -CN nas.example.com `
     -San dns=nas.example.com,ipaddress=10.0.0.5 `
     -Eku 1.3.6.1.5.5.7.3.1 -Out ./nas.req -Backend certreq

# 用私钥文件合并 CA 签发的证书
pwsh ./csrtool.ps1 merge-pfx -Cert issued.cer -Key ./nas-monitor.key `
     -Out ./nas-monitor.pfx -Password 'change-me'

# 没有私钥文件? 让它去本机证书存储和密钥容器里找
pwsh ./csrtool.ps1 merge-pfx -Cert issued.cer -Out ./nas.pfx -Password 'change-me'

# 把 PFX 拆回 PEM
pwsh ./csrtool.ps1 split-pfx ./nas.pfx -Password 'change-me' -Out ./nas -Der

# 查看 / 校验
pwsh ./csrtool.ps1 info -Cert ./issued.cer
pwsh ./csrtool.ps1 verify -Cert ./issued.cer -Key ./nas-monitor.key

# 续期: 主题 / SAN / EKU / 密钥长度全部从旧证书里取, 生成新的 CSR 和私钥
pwsh ./csrtool.ps1 renew -Cert ./issued.cer -Out ./nas-renew.req -KeyOut ./nas-renew.key

# 续期顺便换名字 (只覆盖 CN, 其余保持不变)
pwsh ./csrtool.ps1 renew -Cert ./nas.pfx -Password 'change-me' -CN nas2.example.com `
     -Out ./nas2.req -KeyOut ./nas2.key

# 批量续期: 整个目录一次做完, 再出一份 CSV 报告
pwsh ./csrtool.ps1 renew-batch ./certs -Out ./renewed -Password 'change-me'

# 先看看会做什么, 一个文件都不写
pwsh ./csrtool.ps1 renew-batch ./certs -Out ./renewed -DryRun

# 带密钥用法: TLS 服务器证书 = 数字签名 + 密钥加密
pwsh ./csrtool.ps1 new-csr -CN www.example.com -KeyUsage digitalSignature,keyEncipherment `
     -KeyOut ./www.key -Out ./www.req

# 续期时改密钥用法 (其余照旧); 用 none 去掉该扩展
pwsh ./csrtool.ps1 renew -Cert ./issued.cer -KeyUsage digitalSignature `
     -Out ./renewed.req -KeyOut ./renewed.key
```

## 几个关键实现细节

**多 EKU 的 INF 写法。** `certreq` 只接受这一种：

```ini
[EnhancedKeyUsageExtension]
OID=1.3.6.1.5.5.7.3.2
OID=1.3.6.1.5.5.7.3.1
```

`2.5.29.37 = "{text}A&{text}B"`、重复的 `[Extensions]` 行、`OID=A,B`
都会以不同的错误失败。而 SAN 恰恰相反，它**可以**用 `&` 连接 ——
这两个扩展不对称，是很常见的坑。

**KeyUsage 为什么只能走 .NET 后端。** `certreq` 的请求文件里没有
`KeyUsage` 的位置（`[NewRequest] KeyUsage=0xA0` 会被静默忽略，
`[Extensions] 2.5.29.15="{hex}..."` 会直接报错），所以这个扩展只能由
代码手写 DER 并直接生成 CSR。位编码本身有两个细节：首字节是 bit7→bit0，
最后声明"补零位数"必须精确（例如 `digitalSignature+keyEncipherment`
= `03 02 05 A0`，末字节剩余 5 个补零位）。

**可再导出的 PFX。** 用无参 `RSACryptoServiceProvider` 创建密钥，
打包出的 PFX 私钥以后**导不出来**（`ExportParameters(true)` 报
"The requested operation is not supported"）。正确做法是指定
`ProviderType = 24`（`PROV_RSA_AES`）的命名容器。.NET Core 上不需要这么绕，
Linux/macOS 上根本没有 CSP —— 代码按平台自动选择。

**.NET Framework 与 .NET Core 的差异。** `X509SubjectAlternativeNameExtension`
和 `RSA.ExportPkcs8PrivateKey` 在 .NET Framework 4.8 里**不存在**；
`EphemeralKeySet` 导入的私钥也**不可再导出**。工具会先探测运行时能力，
缺 API 时用自己拼的 ASN.1 补上（例如 PKCS#8 包装）。

**编码规则**（这个项目依赖它们）：

| 文件类型 | 编码 | 原因 |
|---|---|---|
| `*.ps1` | UTF-8 **带 BOM** | 无 BOM 时 Windows PowerShell 5.1 按 ANSI 读，中文全乱码并导致语法错误 |
| `*.bat` | ASCII，**无 BOM** | `cmd.exe` 会把 BOM 当成第一条命令的一部分 |
| `*.txt` / `*.md` | UTF-8（`.txt` 带 BOM） | 记事本才认得出中文 |

## 项目结构

```
CertToolkit.ps1          图形界面 (Windows, PS 5.1 + PS 7)
csrtool.ps1              命令行 (所有平台)
CertHelper.ps1           加载器 —— 保留旧函数名, 老调用方式仍可用
lib/
  CertI18n.ps1           中英文文案与语言探测
  CertCore.ps1           ASN.1/DER、PEM、RSA、CSR、PFX、证书读写
  CertWindows.ps1        certreq、证书存储、密钥容器
tests/
  selftest.ps1           库自检 (两个 PS 版本)
  clitest.ps1            CLI 端到端测试 (两个 PS 版本)
启动证书工具箱.bat        Windows 图形界面启动器
Start-CertToolkit.bat     同上 (英文文件名)
start-cert-toolkit.sh     Linux/macOS 启动器 (命令行)
CSR-Generator.ps1         旧版单页工具, 仅作参考保留
```

## 测试

```powershell
# 库: CSR、PFX 往返、PEM、DN/SAN 编码、多语言覆盖
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\selftest.ps1
pwsh -NoProfile -File .\tests\selftest.ps1

# CLI 端到端 (会自动在两个运行时各跑一遍)
pwsh -NoProfile -File .\tests\clitest.ps1

# 图形界面功能冒烟测试 (真实驱动界面代码路径)
pwsh -NoProfile -STA -File .\CertToolkit.ps1 -SelfTest
```

三个套件都应报告 `0 failed`。

## 参与贡献

欢迎提交 Issue 和 PR。这个代码库有几条**不那么显然的硬规则** ——
文件编码是功能的一部分、两个 PowerShell 运行时都必须能跑、每个界面文案都要中英各一份。
这些规则以及我们已经踩过的坑（5.1 里的 `$IsWindows`、.NET Framework 的
`EphemeralKeySet`、PowerShell 把嵌套 `byte[]` 拍平……）都写在
[CONTRIBUTING.md](CONTRIBUTING.md) 里。

- [行为准则](CODE_OF_CONDUCT.md) — Contributor Covenant 2.1
- [安全策略](SECURITY.md) — 漏洞请走**私下渠道**，不要开公开 issue
- [Issue 模板](.github/ISSUE_TEMPLATE) 与 [PR 检查清单](.github/PULL_REQUEST_TEMPLATE.md)
- CI 必须绿；跑测试不需要任何 Secrets

## 安全提示

- 私钥**不会**写进 CSR 文件 —— `.req` / `.csr` 随便传都没事。
- 导出的 `-key.pem` 是**明文私钥**，等于你的身份：不要外发、不要提交
  （见 `.gitignore`），存放要当心。
- 除非你主动勾选「允许 certreq -accept 自动配对」，图形界面**不会**往证书存储里装东西。
- 可移植模式完全不碰任何证书存储。

## 许可证

MIT —— 见 [LICENSE](LICENSE)。

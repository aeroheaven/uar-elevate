# UAR Elevate

带图形界面的 Android 提权工具，引擎是 **CVE-2026-143204（UAR，TCP 乱序队列）**。
三件事都由用户自己选，工具不替你决定：

1. **授权通道** —— Shizuku / Sui，或 Stellar；没有可用通道就不动。
2. **boot 镜像** —— 手动挑一个 `boot.img`，符号从它的 kallsyms 里读，结构体偏移从它的 `.BTF` 里读。
3. **root 管理器** —— 手动在列表里选一个（KernelSU 系 / APatch / Magisk），工具按它的方式收尾。

> **警告**
> 这个工具会主动破坏内核状态。一次失败的利用可能导致重启、数据损坏或无法开机。
> 只在你自己拥有、并且能自己恢复的设备上运行。

## 为什么参数要现场生成

上游 [ylh440104/UAR-Android-CVE-2026-143204](https://github.com/ylh440104/UAR-Android-CVE-2026-143204)
把 10 个符号地址、全部 `sk_buff` / `cred` / SELinux / `msg_msg` 偏移都剥离成了占位值，
不同内核构建不能复用同一组值。这里把它们从编译期宏改成运行期全局变量
（`payload/uar204_config.c`），由 App 解析你选的那个 boot 镜像后写成配置文件，
所以一个二进制就能服务多个内核，不必为每个内核重新编译。

解析结果在界面上直接列出：**已解析多少项、哪些没解析出来**。日志里还会打印镜像 BTF 实际导出的
结构成员名（`[btf] sk_buff size=… members=…`），这样"取不到"到底是镜像里没有、还是字段改了名，
一眼能分辨。取不到的值可以在界面上手工补（每行 `KEY=0x…`），点「应用手工参数」合并进配置。

没解析出来的项
（例如 init 凭据的 security blob 地址、伪造对象在 `msg_msg` 正文里的偏移）不会被瞎猜，
payload 会按守卫直接退出（`exit 10`）并打印 `[layout]` 报告，不会用零值或明显不对的偏移去改内核。
报告逐项列出符号地址、`sk_buff` / `cred` 偏移，并检查：地址是否形如内核指针（`>>48 == 0xffff`）、
偏移是否小于结构体大小、四组 capability 是否按 8 字节连续排列。

## 界面

| 区块 | 内容 |
| --- | --- |
| 1. 授权通道 | 自动 / Shizuku / Stellar 三选一，显示 binder 与授权状态，可刷新、可发起授权 |
| 2. boot 镜像 | 手动选择文件，解析内核 release、kallsyms 符号、BTF 结构；列出未解析项，可手工补 |
| 3. root 管理器 | 手动选择；每项标注「ksud late-load」或「需要修补过的 boot」 |
| 4. 执行 | 部署 payload 与配置到 `/data/local/tmp`，执行，回收日志 |
| 5. 日志 | 实时输出 |

## root 管理器

| 管理器 | 包名 | 收尾方式 |
| --- | --- | --- |
| KernelSU | `me.weishu.kernelsu` | `ksud late-load --kmi <kmi> --allow-shell` |
| KernelSU Next | `com.rifsxd.ksunext` | 同上 |
| BakaSU | `com.resukisu.resukisu` | 同上 |
| SukiSU Ultra | `com.sukisu.ultra` | 同上 |
| SukiSU Nova | `com.sukisu.nova` | 同上 |
| FinaSU | `me.yuki.fina` | 同上 |
| 7kimisu | `com.sevenk.core` | 同上 |
| APatch | `me.bmax.apatch` | 需要修补过的 boot，运行中无法接入 |
| Magisk | `com.topjohnwu.magisk` | 同上 |

`ksud` 从 `/data/adb/ksud` 或 `/data/adb/ksu/bin/ksud` 取，找不到就明确报错，不会静默跳过。

## 构建

CI 在每次 push 时构建，并把产物直接推到 GitHub Release（tag `v*` 或手动触发时勾选
`publish_release`）。workflow 缓存了 Android SDK 组件和 Gradle 依赖。

```sh
# payload（CI 用 NDK 里的 aarch64-linux-android29-clang）
aarch64-linux-android29-clang -O2 -std=gnu11 -static -fno-stack-protector \
  -fno-pic -no-pie -Ipayload payload/uar_143204_lpe.c payload/uar204_config.c \
  -o app/src/main/assets/cve/uar204 -pthread

./gradlew :app:assembleRelease
```

## 签名

所有 Release 用同一把固定密钥签名，不会每次重生成：

| 文件 | 内容 |
| --- | --- |
| `keystore/release.keystore.b64` | PKCS12 密钥库（base64），CI 解码后用于签名 |
| `keystore/signing.properties` | 密码、别名，以及 `EXPECTED_CERT_SHA256` |

证书 SHA-256：`c5bf605a59d477b1fa13d988db2fd6c32245167e46d068d857e22ac12d53257d`

CI 在发布前用 `apksigner verify --print-certs` 校验签名证书必须等于 `EXPECTED_CERT_SHA256`，
不一致就构建失败，不会把别的密钥签出来的包推上 Release。

> 密钥是提交在公开仓库里的（CI token 写不了 Actions secrets），任何有读权限的人都能复现签名。
> 这是取舍，不是疏忽；要改成 Actions secrets 的话把 `keystore/` 从仓库删掉、把四个值放进 secret 即可。

## 状态

| 项 | 状态 |
| --- | --- |
| payload 参数改为运行期注入 | 已在本机（aarch64 + gcc）编译并运行：无配置退出 10，与上游守卫一致 |
| payload 交叉编译 | CI 用 NDK `aarch64-linux-android29-clang` 构建通过，APK 内 `assets/cve/uar204` 为 2.1 MB aarch64 静态 ELF |
| App 构建 | CI 通过（tag `v0.1.0`，run 51403044930），产物已推到 Release |
| 端到端提权 | **未运行**：没有测试设备，且 143204 的若干参数需按目标内核补齐 |
| Stellar 通道 | 客户端按 BassBack 的 Stellar-API 移植（MPL-2.0），编译通过，**未在真机验证** |
| Shizuku 通道 | 沿用 KernelElevate 的反射调用方式，**未在本工具里真机验证** |

Release：<https://github.com/aeroheaven/uar-elevate/releases/latest>

## 许可与来源

GPL-3.0（沿用 KernelElevate 项目的许可）。第三方来源与许可见
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。上游 143204 仓库没有声明许可，
如果你要在别处分发 payload，请先确认它的许可。

## English

A GUI wrapper for the CVE-2026-143204 (UAR, TCP out-of-order queue) exploit.
The user picks everything by hand: the privileged channel (Shizuku / Sui or
Stellar), the boot image whose kallsyms and BTF supply the target parameters,
and the root manager (KernelSU family via `ksud late-load`, APatch / Magisk as
boot-image managers). Target constants live in `payload/uar204_config.c` as
run-time globals instead of compile-time macros, so one payload binary serves
every kernel and nothing is guessed when a value cannot be derived.

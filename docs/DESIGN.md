# 设计与验证边界

## 执行链路

```
用户选通道 ──► Shizuku / Stellar 授权 ──► shell(uid 2000) 进程
                                              │
用户选 boot ──► kallsyms + .BTF ──► uar204.conf │
用户选管理器 ──► 收尾命令脚本 ─────────────────┤
                                              ▼
                            /data/local/tmp/uar204 --config /data/local/tmp/uar204.conf
                                              │
                            提权成功: 同一进程 exec /system/bin/sh (root)
                                              │
                        stdin 里预先排好的 ksud late-load 命令在此执行
```

**为什么把收尾命令预先写进 stdin。** 上游 payload 拿到 root 后是 `execve("/system/bin/sh")`，
进程还在，标准输入还是通道那根管道。把管理器的命令提前写进管道，它们在 exploit 成功、
root shell 起来的瞬间就被读到并执行，不需要第二次提权，也不需要保持一个交互式会话。

**为什么不在一次 `exec` 里拼整串 shell。** payload 约 80 KB，走 argv 会撞
`MAX_ARG_STRLEN`（128 KB）且不安全；`PrivChannel.push` 用 stdin 写文件。

## 通道

| 通道 | 接口 | 取进程 |
| --- | --- | --- |
| Shizuku / Sui | `dev.rikka.shizuku:api 13.1.5` | 反射调 `Shizuku.newProcess`（公开 API 里没有 Shell） |
| Stellar | 自带 `IStellarService` AIDL + provider 回调 | `IStellarService.newProcess` → `IRemoteProcess` |

Stellar 侧：`NativeStellarProvider` 以 `${applicationId}.stellar` 暴露给管理器
（`roro.stellar.manager`），清单里带 `roro.stellar.permissions=stellar`；管理器把
service binder 推进 provider 的 `sendBinder`，之后所有调用走 `NativeStellar.requireService()`。

`AUTO` 只在用户没有明确选择时生效，永远不覆盖手选。

## 参数来源

| 参数组 | 来源 | 说明 |
| --- | --- | --- |
| 10 个符号地址 | 镜像 kallsyms | `anon_pipe_buf_ops`、`commit_creds`、`nfulnl_logger`、`root_user`、`init_user_ns`、`init_ucounts`、`init_groups`、`selinux_state` 等 |
| `UAR_NFULNL_LOGGER_IMAGE_OFF` | `nfulnl_logger - _stext` | 由同一份 kallsyms 算差 |
| `sk_buff` / `cred` 偏移 | 镜像 `.BTF` | `destructor`、`sk`、`head`、`data`、`truesize`、`users`；`usage`、六组 ID、四组 capability、`security`、`user`、`user_ns`、`ucounts`、`group_info` |
| SELinux 偏移 | `.BTF` | `task_security_struct` 的 `sid`/`osid`/`exec_sid`、`selinux_state.enforcing` |
| `msg_msg` 头 | `.BTF` | `sizeof(msg_msg)`、`m_type` 偏移 |
| `UAR_STOCK_SECURITY` | **不可静态导出** | init 凭据的 security blob 是运行期指针，不是符号 |
| `UAR_SKB_FCLONE_BYTES`、`UAR_FAKE_OBJECT_OFFSET`、`UAR_MSG_SID_PATCH_OFF`、`UAR_MSG_SID_TARGET_OFF` | **不可静态导出** | 是 payload 的布局选择，需要按目标内核补齐 |

不可导出的项在界面上列出，payload 的零值守卫会拒绝运行——这一点与上游一致，
本工具只是把「需要你补什么」显式化。

## 布局自检

payload 在动内核之前先自检配置（`payload/uar204_config.c: uar204_layout_validate`）：

- 每个必需项非零，否则打印 `MISSING`
- 符号地址必须满足 `value >> 48 == UAR_KERNEL_TAG`，否则判定"不是内核地址"
- `sk_buff` 偏移必须 < 0x400，`cred` 偏移必须 < `UAR_SIZEOF_CRED`
- `cap_inheritable/permitted/effective/bset` 必须按 8 字节连续

任何一条不过就 `exit 10` 并打印完整 `[layout]` 报告。本机验证：补齐配置 → `[layout] ok`；
故意删掉 `UAR_STOCK_SECURITY`、把 `destructor` 改成 0x900、把 `cap_prm` 改成 0x34 →
报出 3 个问题并拒绝运行。

## 已知限制

- **上发行版本 `uar_143204_lpe.c` 的 `uar_selinux_patch_sids()` 是空实现**：只做校验后
  `return 1`，README 里写的 sid/osid 改写并未落地。本仓库未补写这段逻辑。
- 上游 README 说占位符未填返回 127，代码实际返回 10；真实返回码是 0/1/2/3/4/10。
- 泄漏路径一（读 `/proc/sys/kernel/random/boot_id` 取内核指针）依赖目标内核的具体行为，
  在标准内核上不成立；路径二（`pipe_buffer` ops 扫描）才是常规做法。
- APatch / Magisk 无法在运行中的内核上接入，本工具只做提示，不伪造支持。
- 上游仓库未声明许可，payload 的再分发需要先确认授权。

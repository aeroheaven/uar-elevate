package com.uarelevate.app.elevate

import com.uarelevate.app.boot.Bin
import com.uarelevate.app.boot.ByteSearch
import com.uarelevate.app.boot.BtfParser
import com.uarelevate.app.boot.KallsymsParser
import com.uarelevate.app.boot.BootImage
import com.uarelevate.app.boot.BootImageLoader
import com.uarelevate.app.boot.VendorBootParser

/**
 * `assets/cve/` 下全部资产的唯一路径来源。目录按用途划分：
 *
 * ```
 * assets/cve/
 * ├── devices.json              支持的机型 / 内核清单
 * ├── profiles/<release>.json   每个内核一份：99491 常量 + 99235 锚点组
 * ├── 99491/cve99491            99491 方案：提权链 + KernelSU 加载入口（同一二进制）
 * ├── 99235/ek99235-515         CVE-2026-99235 引擎（5.15，静态 aarch64，只负责提权）
 * ├── 99235/ek99235-510         CVE-2026-99235 引擎（5.10，静态 aarch64，只负责提权）
 * ├── modules/vrpatch.ko        两套方案共用：vr.ko 守卫中和模块
 * └── modules/hdpatch-5.15.ko   两套方案共用：hooks_defend 恢复点补丁
 * ```
 *
 * 方案目录只放该方案的可执行体；内核模块由统一的 KernelSU 加载阶段使用，
 * 两套方案都会推送，所以单独放在 `modules/`（按内核分支命名）。
 *
 * 两套方案的可执行体都以普通资产分发：运行时 push 到 `/data/local/tmp`
 * 再 exec，不占用安装体积、也不需要 jniLibs 解压。
 *
 * 两套方案共用 `profiles/` 里的同一份配置；新增内核只需要加一个
 * `<release>.json` 并在 `devices.json` 登记，不需要动代码。
 */
internal object CveAssets {
    const val ROOT = "cve"
    const val DEVICES = "$ROOT/devices.json"
    const val PROFILES = "$ROOT/profiles"
    const val PAYLOAD_99491 = "$ROOT/99491/cve99491"
    const val VRPATCH = "$ROOT/modules/vrpatch.ko"
    const val HDPATCH_5_15 = "$ROOT/modules/hdpatch-5.15.ko"
    const val ENGINE_99235_515 = "$ROOT/99235/ek99235-515"
    const val ENGINE_99235_510 = "$ROOT/99235/ek99235-510"
}

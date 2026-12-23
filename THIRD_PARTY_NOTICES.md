# Third-party notices

## KernelElevate (in-repo reuse)

`app/src/main/java/com/uarelevate/app/boot/BinaryRead.kt`,
`BootImageLoader.kt`, `KallsymsParser.kt`, `BtfParser.kt`, `VendorBootParser.kt` and the whole
`app/src/main/java/com/uarelevate/app/elevate/` package (`CveConstants`, `CveEngineProfile`,
`CveOfflineAnalyzer`, `CveExecutor`, `CveAssets`, `CveManagers`, `CveSupportedDevices`,
`AllocSiteScanner`) are taken from
[aeroheaven/cve-2026-99491-kernel-elevate](https://github.com/aeroheaven/cve-2026-99491-kernel-elevate)
(GPL-3.0). The same hold for `priv/ShizukuChannel.kt`, which follows that
project's `ShizukuShell.kt` call pattern. The ported executor's `ShizukuShell` calls are
served by `elevate/ShizukuShell.kt` here, which routes them through whichever channel the
user selected instead of Shizuku only.

`app/src/main/assets/cve/99491/cve99491`, `cve/99235/ek99235-510`, `cve/99235/ek99235-515`,
`cve/modules/vrpatch.ko`, `cve/modules/hdpatch-5.15.ko` and `cve/devices.json` are the
prebuilt artifacts of that same project.

## Stellar client (MPL-2.0 / Apache-2.0)

`app/src/main/java/com/uarelevate/app/stellar/NativeStellar.java`,
`NativeStellarProvider.java`, `app/src/main/java/com/stellar/api/BinderContainer.java`
and `app/src/main/aidl/com/stellar/server/*.aidl` were derived from
Stellar-API (`e22b3a0c76305c57a36696b069938d3c356a290b`) as vendored by
[XiaoLeXLDW/mi-bassback-shizuku](https://github.com/XiaoLeXLDW/mi-bassback-shizuku).
Stellar modifications are MPL-2.0; the inherited Shizuku portions are
Apache-2.0. The file headers are kept as they were.

## Shizuku

`dev.rikka.shizuku:api` and `:provider` 13.1.5 (Apache-2.0).

## CVE-2026-143204 UAR payload

`payload/uar_143204_lpe.c`, `payload/ic_uar204_target.h` originate from
[ylh440104/UAR-Android-CVE-2026-143204](https://github.com/ylh440104/UAR-Android-CVE-2026-143204),
which declares no license. The parameter injection in
`payload/uar204_config.c` / `uar204_config.h` is this repository's change: the
compile-time constants became run-time globals so one binary serves every kernel
the user selects.

## KernelSU-Style-UI-Kit

The UI in `ui/MainActivity.kt` is plain Compose Material 3 and does not reuse
that template; no code is carried over.

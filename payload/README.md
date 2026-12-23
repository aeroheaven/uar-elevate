# payload

CVE-2026-143204 (UAR, TCP out-of-order queue) ARM64 payload, prepared for a GUI
that supplies the target parameters at run time.

| File | Role |
| --- | --- |
| `uar_143204_lpe.c` | exploit, unchanged except for the include swap and `--config` |
| `uar204_config.h` | the 50 numeric target parameters as `extern` globals |
| `uar204_config.c` | globals + `key=value` loader |

The upstream header defined the target symbols and struct offsets as
compile-time macros, so every kernel needed its own rebuild. Here they are
globals filled from a file the app writes after parsing the boot image the user
picked:

```sh
aarch64-linux-android29-clang -O2 -std=gnu11 -static -fno-stack-protector \
  -fno-pic -no-pie -Ipayload payload/uar_143204_lpe.c payload/uar204_config.c \
  -o uar204 -pthread
```

```sh
uar204 --config /data/local/tmp/uar204.conf   # or UAR204_CONFIG=...
```

Without a config the payload exits `10` and prints what it needs; that is the
same guard the upstream code had for unfilled placeholders.

On success the payload execs `/system/bin/sh` in the same process. The app sends
the root-manager commands over stdin, so they run as soon as the exploit wins.

# AGENTS.md

Single-file C library: the entire protocol is `ikcp.c` + `ikcp.h`. Everything else is docs, test harness, or build config. `master` is V2 (pluggable congestion control via `struct IKCPOPS` / `ikcp_setcc`); the legacy stable version lives on the `v1` branch.

## Build & verify

CI (`.travis.yml`) is just: `c++ -O3 test.cpp -o test` — it compiles `ikcp.c` **as C++** via `#include "ikcp.c"` in test.cpp, under both gcc and clang. On macOS expect a benign `vsprintf` deprecation warning.

CMake (packaging/install path, not needed for testing): requires CMake >= 4.0; builds lib `kcp` from ikcp.c, and the `kcp_test` binary only when `BUILD_TESTING` is on.

## Running the test (read this first)

`test.cpp` is not a unit-test suite. It is an interactive latency simulation: 3 modes (default / normal / fast), ~20 seconds each, and it **blocks waiting for Enter** (`scanf`) between modes. Run unattended with:

```sh
printf '\n\n\n' | ./test
```

- Exit code is **always 0**, even on failure. Check the output instead: no `ERROR sn ...` lines, and all three `<mode> mode result` summaries at the end.
- stdout is block-buffered when piped; don't expect live streaming output.

## Hard constraints on ikcp.c

- Must remain valid C **and** C++ (compiled as C++ by test.cpp/CI; header uses `extern "C"`).
- Zero system calls, no OS headers, no internal clock or randomness: time is passed into `ikcp_update(kcp, millisec)`, all output goes through the `kcp->output` callback. Never add platform calls inside the protocol.
- New public `ikcp_*` functions must be added to the exports.def symbol list in `CMakeLists.txt` (Windows DLL export path). Note: `ikcp_setcc` is currently missing from that list — fix if you touch the Windows shared-lib path.
- V2 congestion-control hooks: every `kcp->ccops->...` call site NULL-checks the ops pointer and each member; preserve that pattern.
- Wire format is fixed by `protocol.txt` (24-byte header, `conv` in first 4 bytes). Don't change the segment layout casually.

## Docs & style

- `README.md` (Chinese) and `README.en.md` (English) are parallel documents — update both together.
- Sources are UTF-8 with mixed Chinese/English comments; keep UTF-8 (MSVC needs the `/utf-8` flag already set for `kcp_test` because of this).
- C style: tabs, K&R braces, `IUINT32`/`IINT32` integer types defined in ikcp.h.

# Native ELF payload and RAT indicators

The pure Go ELF pass contributes these rules to standalone native scans, APK
extraction and recovered APK scans, including builds without the Rust engine.

| Rule | Severity | Required evidence |
| --- | --- | --- |
| `native.elf_trailing_overlay` | Medium | An `ET_DYN` ELF has more than 64 KiB after every declared file-backed structure and trailing-data entropy exceeds 7.5 bits per byte. |
| `native.wireless_adb_self_grant` | High | One APK/ABI contains a SPAKE2 component and a native library with ADB pairing protocol/defined-function evidence plus a complete `pm grant` command for `WRITE_SECURE_SETTINGS`; the owning manifest requests that permission. |
| `native.c2_rat_profile` | High | One ELF combines a PTY implementation, WebSocket transport and explicit `bank_entry`/`keylog` action JSON, or a `ScreenVm` implementation with screen/touch control commands. |

These are static threat heuristics, not application vulnerability findings.
They do not establish execution, successful pairing or permission grants,
accessibility activation, an executable second stage or HVNC operation.
The ADB command must name the manifest package or use a recognized format
placeholder; a placeholder's runtime value remains unresolved. Ordinary
SPAKE2, terminal, WebSocket and screen libraries alone do not trigger a high
finding. APK boundaries and ABIs cannot supply each other's missing evidence.

ELF overlay boundaries include the ELF header, both header tables, all
nonempty program file ranges and all file-backed sections. `SHT_NOBITS`
does not consume file bytes. Malformed/truncated ranges prevent an overlay
claim. ELF32/64 and both byte orders are supported. Entropy reads at most
8 MiB; larger tails use distributed 64 KiB samples and disclose incomplete
coverage. Native string/symbol evidence includes original file offsets;
inspection budgets bound work on malformed files.

`native.wireless_adb_secure_settings_grant` is the informational native
witness used by the APK correlation. Without the owning manifest and SPAKE2
component it remains informational.

Regression coverage includes synthetic ELF fixtures, partial/ordinary
capabilities, malformed ranges and cross-APK/ABI negative controls.
`TestNativeRATLocalAPKPipeline` also checks all three rules against the
optional private APK fixture; it skips when that file is absent and never
executes the sample.

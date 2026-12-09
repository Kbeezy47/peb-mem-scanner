# Windows Memory & PEB Anomaly Scanner (`peb-mem-scanner`)

A lightweight, read-only C++20 triage utility for Windows x64 that inspects running processes' Process Environment Block (PEB) and virtual address space to surface common in-memory evasion and code-injection artifacts.

## What It Detects

| Category | Severity | MITRE ATT&CK | What It Checks |
| :--- | :--- | :--- | :--- |
| `UNBACKED_EXEC_PE` | `HIGH` | `T1620` | Executable `MEM_PRIVATE` pages starting with a valid `MZ` + `PE\0\0` header (reflective DLL loading / manual mapping). |
| `UNLINKED_PEB_MODULE` | `HIGH` | `T1055` | Executable `MEM_IMAGE` regions with a valid PE header whose allocation base is missing from `PEB->Ldr->InMemoryOrderModuleList`. |
| `PEB_IMAGE_MISMATCH` | `HIGH` | `T1055.012` | `PEB.ImageBaseAddress` is not backed by a committed `MEM_IMAGE` section (process hollowing indicator). |
| `MAPPED_EXEC_PE` | `HIGH` | `T1055.001` | Executable `MEM_MAPPED` sections containing a valid PE header (section-based injection). |
| `RWX_PRIVATE_MEM` | `HIGH` / `LOW` | `T1055` | Unbacked `PAGE_EXECUTE_READWRITE` private memory in non-JIT processes. |
| `RX_PRIVATE_MEM` | `MEDIUM` / `INFO` | `T1055` | Unbacked `PAGE_EXECUTE_READ` private memory in non-JIT processes. |
| `RWX_IMAGE_SECTION` | `MEDIUM` | `T1055.001` | Writable and executable (`RWX`) sections inside a loaded `MEM_IMAGE` (inline patching / module stomping). |
| `PEB_BEING_DEBUGGED` | `INFO` | `T1622` | `PEB.BeingDebugged` flag is set. |

### False-Positive Handling
Modern JIT runtimes (Chromium/Edge/Electron, Node.js, Bun, .NET, PowerShell, Java) routinely allocate executable `MEM_PRIVATE` pages for dynamic code generation. By default, `peb-mem-scanner` suppresses non-PE private executable regions inside known JIT runtimes while **still flagging** any `MZ`/`PE` header, unlinked module, or PEB mismatch inside them. Pass `--include-jit` to inspect all JIT regions as well.

## Architecture

- **`include/win_native.hpp`** — Self-contained x64 NT/PEB structures (`PROCESS_BASIC_INFORMATION`, `PEB`, `PEB_LDR_DATA`, `LDR_DATA_TABLE_ENTRY`) and RAII handle wrapper.
- **`src/peb_inspector.cpp`** — Queries `NtQueryInformationProcess`, reads remote PEB fields via `ReadProcessMemory`, validates `ImageBaseAddress`, and walks `InMemoryOrderModuleList` with cycle protection.
- **`src/mem_scanner.cpp`** — Walks committed virtual memory via `VirtualQueryEx`, inspects PE headers on executable regions, and cross-checks `MEM_IMAGE` bases against PEB modules.
- **`src/reporter.cpp`** — Formats console tables and exports structured JSON and CSV triage reports.
- **`src/main.cpp`** — CLI argument parsing, best-effort `SeDebugPrivilege` acquisition, and `CreateToolhelp32Snapshot` process enumeration.

## Requirements

- Windows 10 / 11 (x64)
- CMake 3.20+ and a C++20 compiler (MinGW-w64 / WinLibs `g++` or MSVC / Visual Studio Build Tools)
- Run from an elevated terminal (Administrator) to enable `SeDebugPrivilege` and inspect system/elevated processes

## Build

### MinGW-w64 (WinLibs / Ninja)
```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

### MSVC (Visual Studio)
```powershell
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
```

## Usage

```powershell
# Scan all accessible 64-bit processes (default min severity: medium)
.\build\peb-mem-scanner.exe

# Scan a specific PID and print its PEB module list
.\build\peb-mem-scanner.exe --pid 1234 --dump-modules --severity info

# Filter by process name and export JSON + CSV triage reports
.\build\peb-mem-scanner.exe --name powershell --include-jit --severity low --json report.json --csv report.csv
```

## Disclaimer

This tool is strictly **read-only** (`PROCESS_QUERY_INFORMATION | PROCESS_VM_READ`) and intended for defensive triage, incident response, and Windows internals education on systems you own or are authorized to inspect.

## License

[MIT](LICENSE)

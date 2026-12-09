#include "mem_scanner.hpp"
#include "win_native.hpp"

#include <psapi.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <sstream>
#include <unordered_set>

namespace scanner {

namespace {

std::string protection_to_string(DWORD protect) {
    const DWORD base = protect & 0xFF;
    std::string out;
    switch (base) {
        case PAGE_NOACCESS:          out = "---"; break;
        case PAGE_READONLY:          out = "R--"; break;
        case PAGE_READWRITE:         out = "RW-"; break;
        case PAGE_WRITECOPY:         out = "WC-"; break;
        case PAGE_EXECUTE:           out = "--X"; break;
        case PAGE_EXECUTE_READ:      out = "R-X"; break;
        case PAGE_EXECUTE_READWRITE: out = "RWX"; break;
        case PAGE_EXECUTE_WRITECOPY: out = "WCX"; break;
        default:                     out = "UNK"; break;
    }
    if (protect & PAGE_GUARD) out += "+GUARD";
    return out;
}

std::string mem_type_to_string(DWORD type) {
    switch (type) {
        case MEM_IMAGE:   return "MEM_IMAGE";
        case MEM_MAPPED:  return "MEM_MAPPED";
        case MEM_PRIVATE: return "MEM_PRIVATE";
        default:          return "UNKNOWN";
    }
}

bool is_executable_protect(DWORD protect) {
    if (protect & PAGE_GUARD) return false;
    const DWORD base = protect & 0xFF;
    return base == PAGE_EXECUTE ||
           base == PAGE_EXECUTE_READ ||
           base == PAGE_EXECUTE_READWRITE ||
           base == PAGE_EXECUTE_WRITECOPY;
}

bool is_rwx_protect(DWORD protect) {
    if (protect & PAGE_GUARD) return false;
    const DWORD base = protect & 0xFF;
    return base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY;
}

// Inspects the first page of a region for a valid DOS ("MZ") + NT ("PE\0\0") header.
bool has_pe_header_in_memory(HANDLE proc, uint64_t addr, size_t region_size) {
    const size_t to_read = std::min<size_t>(region_size, 4096);
    if (to_read < sizeof(IMAGE_DOS_HEADER)) return false;

    std::array<uint8_t, 4096> buf{};
    SIZE_T bytes_read = 0;
    if (!ReadProcessMemory(
            proc,
            reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(addr)),
            buf.data(),
            to_read,
            &bytes_read) ||
        bytes_read < sizeof(IMAGE_DOS_HEADER)) {
        return false;
    }

    if (buf[0] != 'M' || buf[1] != 'Z') {
        return false;
    }

    uint32_t e_lfanew = 0;
    std::copy_n(buf.data() + offsetof(IMAGE_DOS_HEADER, e_lfanew), sizeof(uint32_t),
                reinterpret_cast<uint8_t*>(&e_lfanew));

    if (e_lfanew < sizeof(IMAGE_DOS_HEADER) || e_lfanew + 4 > bytes_read) {
        return false;
    }

    return buf[e_lfanew] == 'P' &&
           buf[e_lfanew + 1] == 'E' &&
           buf[e_lfanew + 2] == 0 &&
           buf[e_lfanew + 3] == 0;
}

std::string query_mapped_name(HANDLE proc, uint64_t addr) {
    wchar_t buf[MAX_PATH * 2]{};
    DWORD len = GetMappedFileNameW(
        proc,
        reinterpret_cast<LPVOID>(static_cast<uintptr_t>(addr)),
        buf,
        static_cast<DWORD>(sizeof(buf) / sizeof(wchar_t)));
    if (len == 0) return {};
    return wide_to_utf8(std::wstring(buf, len));
}

} // namespace

bool is_known_jit_process(const std::string& process_name) {
    static const std::unordered_set<std::string> kJitProcs = {
        "chrome.exe", "msedge.exe", "msedgewebview2.exe", "firefox.exe",
        "brave.exe", "opera.exe", "discord.exe", "code.exe", "cursor.exe",
        "slack.exe", "teams.exe", "ms-teams.exe", "steamwebhelper.exe",
        "node.exe", "bun.exe", "deno.exe", "pwsh.exe", "powershell.exe",
        "dotnet.exe", "java.exe", "javaw.exe", "python.exe", "pythonw.exe",
        "searchhost.exe", "widgets.exe", "nvidia overlay.exe", "nvidia app.exe",
        "fancontrol.exe", "rainmeter.exe", "lively.exe"
    };
    return kJitProcs.count(to_lower_ascii(process_name)) > 0;
}

void scan_process_memory(HANDLE process_handle, const ScanOptions& options, ProcessReport& report) {
    report.is_known_jit = is_known_jit_process(report.name);

    // Track PEB-linked module base addresses to spot unlinked MEM_IMAGE allocations.
    std::unordered_set<uint64_t> known_image_bases;
    known_image_bases.reserve(report.modules.size());
    for (const auto& mod : report.modules) {
        known_image_bases.insert(mod.base_address);
    }

    std::unordered_set<uint64_t> reported_unlinked_bases;

    uintptr_t cursor = 0;
    MEMORY_BASIC_INFORMATION mbi{};

    while (VirtualQueryEx(process_handle, reinterpret_cast<LPCVOID>(cursor), &mbi, sizeof(mbi)) == sizeof(mbi)) {
        const uintptr_t base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        const uintptr_t alloc_base = reinterpret_cast<uintptr_t>(mbi.AllocationBase);
        const size_t size = mbi.RegionSize;

        if (size == 0) break;
        report.regions_scanned++;

        if (mbi.State == MEM_COMMIT && is_executable_protect(mbi.Protect)) {
            const bool rwx = is_rwx_protect(mbi.Protect);
            const std::string prot_str = protection_to_string(mbi.Protect);
            const std::string type_str = mem_type_to_string(mbi.Type);

            if (mbi.Type == MEM_PRIVATE) {
                const bool pe_header = has_pe_header_in_memory(process_handle, base, size);

                if (pe_header) {
                    Finding f;
                    f.severity = Severity::High;
                    f.category = "UNBACKED_EXEC_PE";
                    f.mitre_technique = "T1620";
                    f.address = base;
                    f.region_size = size;
                    f.protection = prot_str;
                    f.memory_type = type_str;
                    f.details = "Executable MEM_PRIVATE region starts with a valid MZ/PE header (strong reflective DLL / manual mapping indicator).";
                    report.findings.push_back(std::move(f));
                } else if (!report.is_known_jit || options.include_jit_private_exec) {
                    Finding f;
                    f.severity = rwx ? (report.is_known_jit ? Severity::Low : Severity::High)
                                     : (report.is_known_jit ? Severity::Info : Severity::Medium);
                    f.category = rwx ? "RWX_PRIVATE_MEM" : "RX_PRIVATE_MEM";
                    f.mitre_technique = "T1055";
                    f.address = base;
                    f.region_size = size;
                    f.protection = prot_str;
                    f.memory_type = type_str;
                    f.details = report.is_known_jit
                        ? "Executable MEM_PRIVATE region in a known JIT runtime (commonly dynamic codegen; verify if unexpected)."
                        : "Unbacked executable MEM_PRIVATE region in a non-JIT process (potential shellcode or injected code).";
                    report.findings.push_back(std::move(f));
                }
            } else if (mbi.Type == MEM_MAPPED) {
                const bool pe_header = has_pe_header_in_memory(process_handle, base, size);
                if (pe_header) {
                    Finding f;
                    f.severity = Severity::High;
                    f.category = "MAPPED_EXEC_PE";
                    f.mitre_technique = "T1055.001";
                    f.address = base;
                    f.region_size = size;
                    f.protection = prot_str;
                    f.memory_type = type_str;
                    std::string mapped = query_mapped_name(process_handle, base);
                    f.details = mapped.empty()
                        ? "Executable MEM_MAPPED section with valid MZ/PE header and no mapped file path (possible section injection)."
                        : ("Executable MEM_MAPPED section with valid MZ/PE header backed by: " + mapped);
                    report.findings.push_back(std::move(f));
                }
            } else if (mbi.Type == MEM_IMAGE) {
                // Flag RWX sections inside loaded images (inline hooking / module stomping).
                if (rwx) {
                    Finding f;
                    f.severity = Severity::Medium;
                    f.category = "RWX_IMAGE_SECTION";
                    f.mitre_technique = "T1055.001";
                    f.address = base;
                    f.region_size = size;
                    f.protection = prot_str;
                    f.memory_type = type_str;
                    std::string mapped = query_mapped_name(process_handle, alloc_base);
                    f.details = mapped.empty()
                        ? "MEM_IMAGE region has writable+executable (RWX) permissions."
                        : ("MEM_IMAGE region has RWX permissions in: " + mapped);
                    report.findings.push_back(std::move(f));
                }

                // Cross-check MEM_IMAGE allocation base against PEB InMemoryOrderModuleList.
                if (!known_image_bases.empty() &&
                    alloc_base != 0 &&
                    known_image_bases.count(alloc_base) == 0 &&
                    reported_unlinked_bases.insert(alloc_base).second) {
                    if (has_pe_header_in_memory(process_handle, alloc_base, 4096)) {
                        Finding f;
                        f.severity = Severity::High;
                        f.category = "UNLINKED_PEB_MODULE";
                        f.mitre_technique = "T1055";
                        f.address = alloc_base;
                        f.region_size = size;
                        f.protection = prot_str;
                        f.memory_type = type_str;
                        std::string mapped = query_mapped_name(process_handle, alloc_base);
                        f.details = mapped.empty()
                            ? "Executable MEM_IMAGE with MZ/PE header is absent from PEB InMemoryOrderModuleList (possible module unlinking)."
                            : ("Executable MEM_IMAGE absent from PEB InMemoryOrderModuleList: " + mapped);
                        report.findings.push_back(std::move(f));
                    }
                }
            }
        }

        const uintptr_t next = base + size;
        if (next <= cursor) break; // Overflow guard
        cursor = next;
    }
}

} // namespace scanner

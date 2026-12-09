#include "peb_inspector.hpp"
#include "win_native.hpp"

#include <psapi.h>
#include <unordered_set>
#include <vector>

namespace scanner {

namespace {

NtQueryInformationProcessFn get_nt_query_information_process() {
    static NtQueryInformationProcessFn fn = []() -> NtQueryInformationProcessFn {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (!ntdll) return nullptr;
        return reinterpret_cast<NtQueryInformationProcessFn>(
            reinterpret_cast<void*>(GetProcAddress(ntdll, "NtQueryInformationProcess")));
    }();
    return fn;
}

template <typename T>
bool read_remote(HANDLE proc, uint64_t remote_addr, T& out) {
    if (remote_addr == 0) return false;
    SIZE_T bytes_read = 0;
    return ReadProcessMemory(
               proc,
               reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(remote_addr)),
               &out,
               sizeof(T),
               &bytes_read) != FALSE &&
           bytes_read == sizeof(T);
}

std::string read_remote_unicode_string(HANDLE proc, const UnicodeString64& ustr) {
    if (ustr.Length == 0 || ustr.Buffer == 0 || ustr.Length > 4096) {
        return {};
    }
    const size_t wchar_count = ustr.Length / sizeof(wchar_t);
    std::wstring buf(wchar_count, L'\0');
    SIZE_T bytes_read = 0;
    if (!ReadProcessMemory(
            proc,
            reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(ustr.Buffer)),
            buf.data(),
            wchar_count * sizeof(wchar_t),
            &bytes_read) ||
        bytes_read == 0) {
        return {};
    }
    buf.resize(bytes_read / sizeof(wchar_t));
    while (!buf.empty() && buf.back() == L'\0') {
        buf.pop_back();
    }
    return wide_to_utf8(buf);
}

std::string query_mapped_file(HANDLE proc, uint64_t addr) {
    wchar_t path_buf[MAX_PATH * 2]{};
    DWORD len = GetMappedFileNameW(
        proc,
        reinterpret_cast<LPVOID>(static_cast<uintptr_t>(addr)),
        path_buf,
        static_cast<DWORD>(sizeof(path_buf) / sizeof(wchar_t)));
    if (len == 0) return {};
    return wide_to_utf8(std::wstring(path_buf, len));
}

} // namespace

bool inspect_process_peb(HANDLE process_handle, ProcessReport& report) {
    auto nt_query = get_nt_query_information_process();
    if (!nt_query) return false;

    ProcessBasicInformation64 pbi{};
    ULONG ret_len = 0;
    LONG status = nt_query(process_handle, 0 /* ProcessBasicInformation */, &pbi, sizeof(pbi), &ret_len);
    if (status != 0 || pbi.PebBaseAddress == 0) {
        return false;
    }

    report.peb_address = pbi.PebBaseAddress;

    PebHeader64 peb{};
    if (!read_remote(process_handle, pbi.PebBaseAddress, peb)) {
        return false;
    }

    report.being_debugged = (peb.BeingDebugged != 0);
    report.peb_image_base = peb.ImageBaseAddress;

    if (report.being_debugged) {
        Finding f;
        f.severity = Severity::Info;
        f.category = "PEB_BEING_DEBUGGED";
        f.mitre_technique = "T1622";
        f.address = pbi.PebBaseAddress;
        f.region_size = sizeof(PebHeader64);
        f.memory_type = "PEB";
        f.protection = "N/A";
        f.details = "PEB.BeingDebugged flag is set (debugger attached or flag modified).";
        report.findings.push_back(std::move(f));
    }

    // Validate PEB.ImageBaseAddress backing (detects unmapped/hollowed main image).
    if (peb.ImageBaseAddress != 0) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQueryEx(
                process_handle,
                reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(peb.ImageBaseAddress)),
                &mbi,
                sizeof(mbi)) == sizeof(mbi)) {
            if (mbi.State != MEM_COMMIT || mbi.Type != MEM_IMAGE) {
                Finding f;
                f.severity = Severity::High;
                f.category = "PEB_IMAGE_MISMATCH";
                f.mitre_technique = "T1055.012";
                f.address = peb.ImageBaseAddress;
                f.region_size = mbi.RegionSize;
                f.memory_type = (mbi.Type == MEM_PRIVATE) ? "MEM_PRIVATE"
                              : (mbi.Type == MEM_MAPPED)  ? "MEM_MAPPED"
                                                          : "OTHER";
                f.protection = "N/A";
                f.details = "PEB.ImageBaseAddress is not backed by a committed MEM_IMAGE section (possible process hollowing).";
                report.findings.push_back(std::move(f));
            } else {
                std::string mapped = query_mapped_file(process_handle, peb.ImageBaseAddress);
                if (mapped.empty()) {
                    Finding f;
                    f.severity = Severity::Medium;
                    f.category = "PEB_IMAGE_UNBACKED_PATH";
                    f.mitre_technique = "T1055.012";
                    f.address = peb.ImageBaseAddress;
                    f.region_size = mbi.RegionSize;
                    f.memory_type = "MEM_IMAGE";
                    f.protection = "N/A";
                    f.details = "PEB.ImageBaseAddress is MEM_IMAGE but GetMappedFileNameW returned no backing file path.";
                    report.findings.push_back(std::move(f));
                }
            }
        }
    }

    // Walk PEB->Ldr->InMemoryOrderModuleList.
    if (peb.Ldr == 0) return true;

    PebLdrData64 ldr{};
    if (!read_remote(process_handle, peb.Ldr, ldr)) {
        return true;
    }

    const uint64_t list_head = peb.Ldr + offsetof(PebLdrData64, InMemoryOrderModuleList);
    uint64_t current = ldr.InMemoryOrderModuleList.Flink;
    std::unordered_set<uint64_t> visited;
    constexpr size_t kMaxModules = 1024;

    while (current != 0 && current != list_head && visited.size() < kMaxModules) {
        if (!visited.insert(current).second) {
            break; // Guard against corrupted/cyclic linked list
        }

        LdrDataTableEntryInMem64 entry{};
        if (!read_remote(process_handle, current, entry)) {
            break;
        }

        if (entry.DllBase != 0) {
            ModuleEntry mod;
            mod.base_address = entry.DllBase;
            mod.size_of_image = entry.SizeOfImage;
            mod.base_name = read_remote_unicode_string(process_handle, entry.BaseDllName);
            mod.full_path = read_remote_unicode_string(process_handle, entry.FullDllName);
            report.modules.push_back(std::move(mod));
        }

        current = entry.InMemoryOrderLinks.Flink;
    }

    report.peb_module_count = report.modules.size();
    return true;
}

} // namespace scanner

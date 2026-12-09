#include <windows.h>
#include <tlhelp32.h>

#include <algorithm>
#include <chrono>
#include <iostream>
#include <string>
#include <vector>

#include "mem_scanner.hpp"
#include "peb_inspector.hpp"
#include "reporter.hpp"
#include "types.hpp"
#include "win_native.hpp"

namespace {

using namespace scanner;

void print_usage() {
    std::cout
        << "peb-mem-scanner - Read-only Windows Memory & PEB Anomaly Scanner (x64)\n\n"
        << "Usage:\n"
        << "  peb-mem-scanner [options]\n\n"
        << "Options:\n"
        << "  --all                  Scan all accessible 64-bit processes (default)\n"
        << "  --pid <PID>            Scan a single target process ID\n"
        << "  --name <substring>     Filter processes by case-insensitive name substring\n"
        << "  --severity <level>     Minimum severity: info, low, medium (default), high\n"
        << "  --include-jit          Include non-PE private executable regions in known JIT runtimes\n"
        << "  --dump-modules         Print PEB InMemoryOrderModuleList entries for matched processes\n"
        << "  --json <path>          Write structured JSON report to file\n"
        << "  --csv <path>           Write flat CSV triage report to file\n"
        << "  -h, --help             Show this help message\n";
}

bool parse_severity(const std::string& raw, Severity& out) {
    const std::string s = to_lower_ascii(raw);
    if (s == "info")   { out = Severity::Info;   return true; }
    if (s == "low")    { out = Severity::Low;    return true; }
    if (s == "medium") { out = Severity::Medium; return true; }
    if (s == "high")   { out = Severity::High;   return true; }
    return false;
}

bool enable_debug_privilege() {
    HANDLE raw_token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &raw_token)) {
        return false;
    }
    UniqueHandle token(raw_token);

    LUID luid{};
    if (!LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid)) {
        return false;
    }

    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    if (!AdjustTokenPrivileges(token.get(), FALSE, &tp, sizeof(tp), nullptr, nullptr)) {
        return false;
    }
    return GetLastError() == ERROR_SUCCESS;
}

std::string query_full_image_path(HANDLE proc) {
    wchar_t buf[MAX_PATH * 2]{};
    DWORD size = static_cast<DWORD>(sizeof(buf) / sizeof(wchar_t));
    if (QueryFullProcessImageNameW(proc, 0, buf, &size)) {
        return wide_to_utf8(std::wstring(buf, size));
    }
    return {};
}

struct ProcessCandidate {
    uint32_t pid = 0;
    std::string name;
};

std::vector<ProcessCandidate> enumerate_processes() {
    std::vector<ProcessCandidate> out;
    UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap) return out;

    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snap.get(), &entry)) {
        do {
            if (entry.th32ProcessID == 0 || entry.th32ProcessID == 4) {
                continue; // Skip Idle & System kernel process
            }
            ProcessCandidate cand;
            cand.pid = entry.th32ProcessID;
            cand.name = wide_to_utf8(entry.szExeFile);
            out.push_back(std::move(cand));
        } while (Process32NextW(snap.get(), &entry));
    }
    return out;
}

} // namespace

int main(int argc, char* argv[]) {
    ScanOptions options;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            print_usage();
            return 0;
        } else if (arg == "--all") {
            options.scan_all = true;
            options.target_pid = 0;
        } else if (arg == "--pid" && i + 1 < argc) {
            try {
                options.target_pid = static_cast<uint32_t>(std::stoul(argv[++i]));
                options.scan_all = false;
            } catch (...) {
                std::cerr << "Invalid --pid value.\n";
                return 1;
            }
        } else if (arg == "--name" && i + 1 < argc) {
            options.name_filter = to_lower_ascii(argv[++i]);
        } else if (arg == "--severity" && i + 1 < argc) {
            if (!parse_severity(argv[++i], options.min_severity)) {
                std::cerr << "Invalid --severity value. Use: info, low, medium, high.\n";
                return 1;
            }
        } else if (arg == "--include-jit") {
            options.include_jit_private_exec = true;
        } else if (arg == "--dump-modules") {
            options.dump_modules = true;
        } else if (arg == "--json" && i + 1 < argc) {
            options.json_out_path = argv[++i];
        } else if (arg == "--csv" && i + 1 < argc) {
            options.csv_out_path = argv[++i];
        } else {
            std::cerr << "Unknown or incomplete argument: " << arg << "\n";
            print_usage();
            return 1;
        }
    }

    const auto start_ts = std::chrono::steady_clock::now();
    const bool debug_priv = enable_debug_privilege();
    if (!debug_priv) {
        std::cerr << "[note] SeDebugPrivilege not enabled (run elevated to inspect protected/system processes).\n";
    }

    auto candidates = enumerate_processes();
    std::vector<ProcessCandidate> filtered;
    for (const auto& c : candidates) {
        if (!options.scan_all && c.pid != options.target_pid) continue;
        if (!options.name_filter.empty() &&
            to_lower_ascii(c.name).find(options.name_filter) == std::string::npos) {
            continue;
        }
        filtered.push_back(c);
    }

    if (!options.scan_all && filtered.empty() && options.target_pid != 0) {
        filtered.push_back({options.target_pid, "<unknown>"});
    }

    ScanSummary summary;
    summary.total_processes = filtered.size();

    std::vector<ProcessReport> reports;
    reports.reserve(filtered.size());

    for (const auto& cand : filtered) {
        ProcessReport rep;
        rep.pid = cand.pid;
        rep.name = cand.name;

        UniqueHandle proc(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, cand.pid));
        if (!proc) {
            rep.access_denied = true;
            summary.access_denied_processes++;
            reports.push_back(std::move(rep));
            continue;
        }

        BOOL wow64 = FALSE;
        if (IsWow64Process(proc.get(), &wow64) && wow64) {
            rep.is_wow64 = true;
            summary.skipped_wow64_processes++;
            reports.push_back(std::move(rep));
            continue;
        }

        rep.image_path = query_full_image_path(proc.get());
        inspect_process_peb(proc.get(), rep);
        scan_process_memory(proc.get(), options, rep);

        // Filter findings by minimum severity threshold.
        rep.findings.erase(
            std::remove_if(rep.findings.begin(), rep.findings.end(),
                           [&](const Finding& f) { return f.severity < options.min_severity; }),
            rep.findings.end());

        for (const auto& f : rep.findings) {
            summary.total_findings++;
            switch (f.severity) {
                case Severity::High:   summary.high_findings++;   break;
                case Severity::Medium: summary.medium_findings++; break;
                case Severity::Low:    summary.low_findings++;    break;
                case Severity::Info:   summary.info_findings++;   break;
            }
        }

        summary.scanned_processes++;
        reports.push_back(std::move(rep));
    }

    const auto end_ts = std::chrono::steady_clock::now();
    summary.elapsed_ms = std::chrono::duration<double, std::milli>(end_ts - start_ts).count();

    print_console_report(reports, summary, options);

    if (!options.json_out_path.empty()) {
        if (write_json_report(options.json_out_path, reports, summary)) {
            std::cout << "JSON report written to: " << options.json_out_path << "\n";
        } else {
            std::cerr << "Failed to write JSON report to: " << options.json_out_path << "\n";
        }
    }

    if (!options.csv_out_path.empty()) {
        if (write_csv_report(options.csv_out_path, reports)) {
            std::cout << "CSV report written to: " << options.csv_out_path << "\n";
        } else {
            std::cerr << "Failed to write CSV report to: " << options.csv_out_path << "\n";
        }
    }

    return 0;
}

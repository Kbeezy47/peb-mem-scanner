#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace scanner {

enum class Severity {
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3
};

inline const char* severity_to_string(Severity s) {
    switch (s) {
        case Severity::Info:   return "INFO";
        case Severity::Low:    return "LOW";
        case Severity::Medium: return "MEDIUM";
        case Severity::High:   return "HIGH";
    }
    return "UNKNOWN";
}

struct ModuleEntry {
    uint64_t base_address = 0;
    uint32_t size_of_image = 0;
    std::string base_name;
    std::string full_path;
};

struct Finding {
    Severity severity = Severity::Info;
    std::string category;        // e.g. UNBACKED_EXEC_PE, RWX_PRIVATE, UNLINKED_MODULE, PEB_IMAGE_MISMATCH
    std::string mitre_technique; // e.g. T1055.001, T1620, T1055.012
    uint64_t address = 0;
    uint64_t region_size = 0;
    std::string protection;
    std::string memory_type;
    std::string details;
};

struct ProcessReport {
    uint32_t pid = 0;
    std::string name;
    std::string image_path;
    bool access_denied = false;
    bool is_wow64 = false;
    bool is_known_jit = false;
    bool being_debugged = false;
    uint64_t peb_address = 0;
    uint64_t peb_image_base = 0;
    size_t peb_module_count = 0;
    size_t regions_scanned = 0;
    std::vector<ModuleEntry> modules;
    std::vector<Finding> findings;
};

struct ScanOptions {
    bool scan_all = true;
    uint32_t target_pid = 0;
    std::string name_filter;
    Severity min_severity = Severity::Medium;
    bool include_jit_private_exec = false;
    bool dump_modules = false;
    std::string json_out_path;
    std::string csv_out_path;
};

struct ScanSummary {
    size_t total_processes = 0;
    size_t scanned_processes = 0;
    size_t access_denied_processes = 0;
    size_t skipped_wow64_processes = 0;
    size_t total_findings = 0;
    size_t high_findings = 0;
    size_t medium_findings = 0;
    size_t low_findings = 0;
    size_t info_findings = 0;
    double elapsed_ms = 0.0;
};

} // namespace scanner

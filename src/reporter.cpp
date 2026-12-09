#include "reporter.hpp"

#include <cstdio>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>

namespace scanner {

namespace {

std::string hex_addr(uint64_t addr) {
    std::ostringstream oss;
    oss << "0x" << std::hex << std::uppercase << std::setw(12) << std::setfill('0') << addr;
    return oss.str();
}

std::string format_size(uint64_t bytes) {
    std::ostringstream oss;
    if (bytes >= 1024 * 1024) {
        oss << std::fixed << std::setprecision(1) << (static_cast<double>(bytes) / (1024.0 * 1024.0)) << " MB";
    } else if (bytes >= 1024) {
        oss << (bytes / 1024) << " KB";
    } else {
        oss << bytes << " B";
    }
    return oss.str();
}

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '\"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

std::string csv_escape(const std::string& s) {
    bool needs_quotes = false;
    for (char c : s) {
        if (c == ',' || c == '"' || c == '\n' || c == '\r') {
            needs_quotes = true;
            break;
        }
    }
    if (!needs_quotes) return s;
    std::string out = "\"";
    for (char c : s) {
        if (c == '"') out += "\"\"";
        else out.push_back(c);
    }
    out += "\"";
    return out;
}

} // namespace

void print_console_report(
    const std::vector<ProcessReport>& reports,
    const ScanSummary& summary,
    const ScanOptions& options) {

    std::cout << "\n=== Windows Memory & PEB Anomaly Scanner ===\n";
    std::cout << "Processes inspected : " << summary.scanned_processes
              << " / " << summary.total_processes
              << " (access denied: " << summary.access_denied_processes
              << ", WoW64 skipped: " << summary.skipped_wow64_processes << ")\n";
    std::cout << "Findings (>= " << severity_to_string(options.min_severity) << ") : "
              << summary.total_findings
              << " [HIGH: " << summary.high_findings
              << ", MEDIUM: " << summary.medium_findings
              << ", LOW: " << summary.low_findings
              << ", INFO: " << summary.info_findings << "]\n";
    std::cout << "Elapsed             : " << std::fixed << std::setprecision(1)
              << summary.elapsed_ms << " ms\n\n";

    bool any_printed = false;
    for (const auto& proc : reports) {
        if (proc.findings.empty() && !options.dump_modules) continue;

        any_printed = true;
        std::cout << "[PID " << proc.pid << "] " << proc.name;
        if (proc.is_known_jit) std::cout << " (JIT runtime)";
        std::cout << " | PEB: " << hex_addr(proc.peb_address)
                  << " | Modules: " << proc.peb_module_count
                  << " | Regions: " << proc.regions_scanned << "\n";

        if (!proc.image_path.empty()) {
            std::cout << "  Path: " << proc.image_path << "\n";
        }

        for (const auto& f : proc.findings) {
            std::cout << "  [" << severity_to_string(f.severity) << "] "
                      << f.category << " (" << f.mitre_technique << ") "
                      << hex_addr(f.address) << " (" << format_size(f.region_size) << ") "
                      << f.memory_type << " " << f.protection << "\n"
                      << "         " << f.details << "\n";
        }

        if (options.dump_modules && !proc.modules.empty()) {
            std::cout << "  PEB Loaded Modules (" << proc.modules.size() << "):\n";
            for (const auto& m : proc.modules) {
                std::cout << "    " << hex_addr(m.base_address)
                          << " (" << format_size(m.size_of_image) << ") "
                          << m.base_name << " -> " << m.full_path << "\n";
            }
        }
        std::cout << "\n";
    }

    if (!any_printed) {
        std::cout << "No anomalies matched the selected severity threshold.\n";
    }
}

bool write_json_report(
    const std::string& path,
    const std::vector<ProcessReport>& reports,
    const ScanSummary& summary) {
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;

    ofs << "{\n";
    ofs << "  \"summary\": {\n";
    ofs << "    \"total_processes\": " << summary.total_processes << ",\n";
    ofs << "    \"scanned_processes\": " << summary.scanned_processes << ",\n";
    ofs << "    \"access_denied_processes\": " << summary.access_denied_processes << ",\n";
    ofs << "    \"skipped_wow64_processes\": " << summary.skipped_wow64_processes << ",\n";
    ofs << "    \"total_findings\": " << summary.total_findings << ",\n";
    ofs << "    \"high_findings\": " << summary.high_findings << ",\n";
    ofs << "    \"medium_findings\": " << summary.medium_findings << ",\n";
    ofs << "    \"low_findings\": " << summary.low_findings << ",\n";
    ofs << "    \"info_findings\": " << summary.info_findings << ",\n";
    ofs << "    \"elapsed_ms\": " << std::fixed << std::setprecision(2) << summary.elapsed_ms << "\n";
    ofs << "  },\n";
    ofs << "  \"processes\": [\n";

    bool first_proc = true;
    for (const auto& p : reports) {
        if (p.findings.empty()) continue;
        if (!first_proc) ofs << ",\n";
        first_proc = false;

        ofs << "    {\n";
        ofs << "      \"pid\": " << p.pid << ",\n";
        ofs << "      \"name\": \"" << json_escape(p.name) << "\",\n";
        ofs << "      \"image_path\": \"" << json_escape(p.image_path) << "\",\n";
        ofs << "      \"is_known_jit\": " << (p.is_known_jit ? "true" : "false") << ",\n";
        ofs << "      \"being_debugged\": " << (p.being_debugged ? "true" : "false") << ",\n";
        ofs << "      \"peb_address\": \"" << hex_addr(p.peb_address) << "\",\n";
        ofs << "      \"peb_image_base\": \"" << hex_addr(p.peb_image_base) << "\",\n";
        ofs << "      \"peb_module_count\": " << p.peb_module_count << ",\n";
        ofs << "      \"regions_scanned\": " << p.regions_scanned << ",\n";
        ofs << "      \"findings\": [\n";

        for (size_t i = 0; i < p.findings.size(); ++i) {
            const auto& f = p.findings[i];
            ofs << "        {\n";
            ofs << "          \"severity\": \"" << severity_to_string(f.severity) << "\",\n";
            ofs << "          \"category\": \"" << json_escape(f.category) << "\",\n";
            ofs << "          \"mitre_technique\": \"" << json_escape(f.mitre_technique) << "\",\n";
            ofs << "          \"address\": \"" << hex_addr(f.address) << "\",\n";
            ofs << "          \"region_size\": " << f.region_size << ",\n";
            ofs << "          \"memory_type\": \"" << json_escape(f.memory_type) << "\",\n";
            ofs << "          \"protection\": \"" << json_escape(f.protection) << "\",\n";
            ofs << "          \"details\": \"" << json_escape(f.details) << "\"\n";
            ofs << "        }" << (i + 1 < p.findings.size() ? "," : "") << "\n";
        }
        ofs << "      ]\n";
        ofs << "    }";
    }

    ofs << "\n  ]\n";
    ofs << "}\n";
    return ofs.good();
}

bool write_csv_report(
    const std::string& path,
    const std::vector<ProcessReport>& reports) {
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;

    ofs << "pid,process_name,image_path,severity,category,mitre_technique,address,region_size,memory_type,protection,details\n";
    for (const auto& p : reports) {
        for (const auto& f : p.findings) {
            ofs << p.pid << ","
                << csv_escape(p.name) << ","
                << csv_escape(p.image_path) << ","
                << severity_to_string(f.severity) << ","
                << csv_escape(f.category) << ","
                << csv_escape(f.mitre_technique) << ","
                << hex_addr(f.address) << ","
                << f.region_size << ","
                << csv_escape(f.memory_type) << ","
                << csv_escape(f.protection) << ","
                << csv_escape(f.details) << "\n";
        }
    }
    return ofs.good();
}

} // namespace scanner

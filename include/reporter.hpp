#pragma once

#include <string>
#include <vector>
#include "types.hpp"

namespace scanner {

void print_console_report(
    const std::vector<ProcessReport>& reports,
    const ScanSummary& summary,
    const ScanOptions& options);

bool write_json_report(
    const std::string& path,
    const std::vector<ProcessReport>& reports,
    const ScanSummary& summary);

bool write_csv_report(
    const std::string& path,
    const std::vector<ProcessReport>& reports);

} // namespace scanner

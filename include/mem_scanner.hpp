#pragma once

#include <windows.h>
#include "types.hpp"

namespace scanner {

// Walks all virtual memory regions of a target process using VirtualQueryEx,
// flagging unbacked executable regions, in-memory PE headers, RWX image sections,
// and executable MEM_IMAGE regions missing from the PEB module list.
void scan_process_memory(HANDLE process_handle, const ScanOptions& options, ProcessReport& report);

// Returns true for common JIT runtimes (browsers, Electron, Node/Bun, .NET, Java)
// that routinely allocate executable MEM_PRIVATE pages for dynamic code generation.
bool is_known_jit_process(const std::string& process_name);

} // namespace scanner

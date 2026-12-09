#pragma once

#include <windows.h>
#include "types.hpp"

namespace scanner {

// Inspects the target process PEB (x64): reads BeingDebugged, ImageBaseAddress,
// walks InMemoryOrderModuleList, and validates image backing.
bool inspect_process_peb(HANDLE process_handle, ProcessReport& report);

} // namespace scanner

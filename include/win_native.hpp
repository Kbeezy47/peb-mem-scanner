#pragma once

#include <windows.h>
#include <cstdint>
#include <string>

namespace scanner {

class UniqueHandle {
public:
    UniqueHandle() = default;
    explicit UniqueHandle(HANDLE h) : handle_(h) {}
    ~UniqueHandle() { reset(); }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    UniqueHandle(UniqueHandle&& other) noexcept : handle_(other.handle_) {
        other.handle_ = nullptr;
    }

    UniqueHandle& operator=(UniqueHandle&& other) noexcept {
        if (this != &other) {
            reset();
            handle_ = other.handle_;
            other.handle_ = nullptr;
        }
        return *this;
    }

    HANDLE get() const { return handle_; }
    explicit operator bool() const { return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE; }

    void reset(HANDLE h = nullptr) {
        if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
        }
        handle_ = h;
    }

private:
    HANDLE handle_ = nullptr;
};

// Minimal x64 Native API definitions to avoid relying on WDK headers.
struct UnicodeString64 {
    USHORT Length;
    USHORT MaximumLength;
    ULONG  Padding;
    uint64_t Buffer;
};

struct ListEntry64 {
    uint64_t Flink;
    uint64_t Blink;
};

struct ProcessBasicInformation64 {
    int32_t  ExitStatus;
    uint32_t Padding0;
    uint64_t PebBaseAddress;
    uint64_t AffinityMask;
    int32_t  BasePriority;
    uint32_t Padding1;
    uint64_t UniqueProcessId;
    uint64_t InheritedFromUniqueProcessId;
};

// Offsets verified for Windows x64 PEB.
struct PebHeader64 {
    uint8_t  InheritedAddressSpace;
    uint8_t  ReadImageFileExecOptions;
    uint8_t  BeingDebugged;
    uint8_t  BitField;
    uint32_t Padding0;
    uint64_t Mutant;
    uint64_t ImageBaseAddress;
    uint64_t Ldr; // Pointer to PEB_LDR_DATA
};

struct PebLdrData64 {
    uint32_t    Length;
    uint8_t     Initialized;
    uint8_t     Padding[3];
    uint64_t    SsHandle;
    ListEntry64 InLoadOrderModuleList;
    ListEntry64 InMemoryOrderModuleList;
    ListEntry64 InInitializationOrderModuleList;
};

// Layout starting at InMemoryOrderLinks (offset +0x10 inside LDR_DATA_TABLE_ENTRY).
struct LdrDataTableEntryInMem64 {
    ListEntry64     InMemoryOrderLinks;         // +0x10
    ListEntry64     InInitializationOrderLinks; // +0x20
    uint64_t        DllBase;                    // +0x30
    uint64_t        EntryPoint;                 // +0x38
    uint32_t        SizeOfImage;                // +0x40
    uint32_t        Padding;                    // +0x44
    UnicodeString64 FullDllName;                // +0x48
    UnicodeString64 BaseDllName;                // +0x58
};

using NtQueryInformationProcessFn = LONG(NTAPI*)(
    HANDLE ProcessHandle,
    ULONG  ProcessInformationClass,
    PVOID  ProcessInformation,
    ULONG  ProcessInformationLength,
    PULONG ReturnLength
);

inline std::string wide_to_utf8(const std::wstring& ws) {
    if (ws.empty()) return {};
    int needed = WideCharToMultiByte(
        CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(
        CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

inline std::string to_lower_ascii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

} // namespace scanner

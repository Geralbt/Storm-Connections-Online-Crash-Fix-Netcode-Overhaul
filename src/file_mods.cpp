#include "netcode_internal.h"
#include "MinHook.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstring>
#include <string>
#include <vector>

// ============================================================================
// [FileDump] Decrypted .xfbin dump (step 1 of a loose-file mod loader)
//
// The game's data archives (data/launch/data1.cpk ...) are bound as ENCRYPTED CPKs ("BindEncryptionCpk"),
// so CPK tools only extract the stored bytes: CRILAYLA-compressed data XOR-ed with a key stream (every file
// starts with the same 8 bytes 8F CF 31 40 76 41 95 D1 instead of "NUCC"/"CRILAYLA").
//
// The game itself decrypts and decompresses every file while loading it. All .xfbin files then go through
// one parser entry (RVA 0x1286860, prints "-------- parsing %s"):
//     [xfb + 0x1D0] = const char* full path, e.g. "sim:data/spc/2sskspl1.xfbin"
//     [xfb + 0x20]  = the stream reader it reads from (plain, decrypted, decompressed bytes)
// It reads the whole file synchronously (header, chunk table, pages) through the stream read function
// (RVA 0x132D6F0: read(reader, dst, n) -> bytes read; [reader + 0] = current position) and closes the reader
// before returning.
//
// So: when a parsed path matches one of the substrings in mod_dump_filter.txt (next to NSUNSC.exe), every
// read of that reader during this parse is written to <game>\mod_dump\<path> at the position it came from.
// Nothing in the game changes: the hooks only copy bytes that the game reads anyway. Without
// mod_dump_filter.txt the hooks are not even installed.
// ============================================================================

namespace StormInternal {

namespace {

constexpr uintptr_t kRva_XfbinParse = 0x1286860;
constexpr uintptr_t kRva_StreamRead = 0x132D6F0;
constexpr size_t    kXfbin_PathPtr  = 0x1D0;
constexpr size_t    kXfbin_Reader   = 0x20;

constexpr uint8_t kPrologue_XfbinParse[] = { 0x48, 0x89, 0x5C, 0x24, 0x18, 0x55, 0x56, 0x57, 0x48, 0x83, 0xEC, 0x40 };
constexpr uint8_t kPrologue_StreamRead[] = { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10,
                                             0x48, 0x89, 0x74, 0x24, 0x18, 0x57 };

using fnXfbinParse_t = uintptr_t(__fastcall*)(void* xfb, void* src);
using fnStreamRead_t = uint32_t(__fastcall*)(void* reader, void* dst, uint32_t n);

fnXfbinParse_t oXfbinParse = nullptr;
fnStreamRead_t oStreamRead = nullptr;

std::wstring             s_GameDir;
std::vector<std::string> s_DumpFilters; // lower-case substrings
bool                     s_DumpEnabled = false;

std::atomic<int>      s_ActiveDumps{0};
std::atomic<uint32_t> s_DumpsSaved{0};
std::atomic<bool>     s_FirstParseLogged{false};

struct ThreadDump {
    void*    reader  = nullptr;
    HANDLE   file    = INVALID_HANDLE_VALUE;
    uint64_t written = 0;
    uint32_t maxEnd  = 0;
    uint32_t reads   = 0;
    uint8_t  head[4] = {};
    bool     haveHead = false;
    bool     failed  = false;
};
thread_local ThreadDump t_Dump;

// ---------------------------------------------------------------------------- helpers

bool ReadGamePathSeh(void* xfb, char* out, size_t cap) noexcept {
    out[0] = '\0';
    __try {
        const char* p = *reinterpret_cast<const char* const*>(reinterpret_cast<const uint8_t*>(xfb) + kXfbin_PathPtr);
        if (!p) return false;
        size_t i = 0;
        for (; i + 1 < cap && p[i] != '\0'; ++i) out[i] = p[i];
        out[i] = '\0';
        return i > 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        out[0] = '\0';
        return false;
    }
}

std::string ToLower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool MatchesFilter(const char* path) {
    const std::string lower = ToLower(path);
    for (const auto& f : s_DumpFilters) {
        if (lower.find(f) != std::string::npos) return true;
    }
    return false;
}

// "sim:data/spc/2sskspl1.xfbin" -> L"data\\spc\\2sskspl1.xfbin" (drive dropped, only safe characters, no "..").
std::wstring RelativeDumpPath(const char* path) {
    const char* p = path;
    const char* colon = std::strchr(path, ':');
    if (colon && colon - path <= 8) p = colon + 1;
    while (*p == '/' || *p == '\\') ++p;

    std::wstring out;
    char prev = '\0';
    for (; *p; ++p) {
        char c = *p;
        if (c == '/' || c == '\\') {
            c = '\\';
        } else if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-' || c == '.')) {
            c = '_';
        }
        if (c == '.' && prev == '.') c = '_';
        out.push_back(static_cast<wchar_t>(c));
        prev = c;
    }
    return out;
}

void CreateParentDirs(const std::wstring& fullPath) {
    for (size_t i = s_GameDir.size() + 1; i < fullPath.size(); ++i) {
        if (fullPath[i] == L'\\') {
            CreateDirectoryW(fullPath.substr(0, i).c_str(), nullptr);
        }
    }
}

void LoadDumpFilters() {
    const std::wstring filterPath = s_GameDir + L"\\mod_dump_filter.txt";
    HANDLE h = CreateFileW(filterPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;

    std::string text;
    char buf[1024];
    DWORD got = 0;
    while (ReadFile(h, buf, sizeof(buf), &got, nullptr) && got > 0 && text.size() < 64 * 1024) {
        text.append(buf, got);
    }
    CloseHandle(h);
    if (text.size() >= 3 && static_cast<uint8_t>(text[0]) == 0xEF && static_cast<uint8_t>(text[1]) == 0xBB &&
        static_cast<uint8_t>(text[2]) == 0xBF) {
        text.erase(0, 3); // UTF-8 BOM from Notepad
    }

    size_t start = 0;
    while (start <= text.size()) {
        size_t end = text.find_first_of("\r\n", start);
        if (end == std::string::npos) end = text.size();
        std::string line = text.substr(start, end - start);
        const size_t b = line.find_first_not_of(" \t");
        const size_t e = line.find_last_not_of(" \t");
        line = (b == std::string::npos) ? std::string() : line.substr(b, e - b + 1);
        if (!line.empty() && line[0] != '#' && line[0] != ';' && line.size() >= 3) {
            s_DumpFilters.push_back(ToLower(line));
        }
        start = end + 1;
    }
    s_DumpEnabled = !s_DumpFilters.empty();
}

bool BeginDump(void* xfb, const char* path) {
    ThreadDump& d = t_Dump;
    if (d.reader != nullptr) return false; // nested parse on this thread: dump only the outer file

    const std::wstring full = s_GameDir + L"\\mod_dump\\" + RelativeDumpPath(path);
    CreateParentDirs(full);
    HANDLE f = CreateFileW(full.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
        LogNetcode("[FileDump] Could not create the dump file for %s (error %lu).", path, GetLastError());
        return false;
    }
    d = ThreadDump{};
    d.reader = reinterpret_cast<uint8_t*>(xfb) + kXfbin_Reader;
    d.file   = f;
    s_ActiveDumps.fetch_add(1, std::memory_order_acq_rel);
    return true;
}

void EndDump(const char* path) {
    ThreadDump& d = t_Dump;
    if (d.file != INVALID_HANDLE_VALUE) CloseHandle(d.file);
    s_ActiveDumps.fetch_sub(1, std::memory_order_acq_rel);

    const bool nucc = d.haveHead && std::memcmp(d.head, "NUCC", 4) == 0;
    const uint64_t holes = (d.maxEnd > d.written) ? (d.maxEnd - d.written) : 0;
    const uint32_t n = s_DumpsSaved.fetch_add(1, std::memory_order_relaxed) + 1;
    LogNetcode("[FileDump] #%u saved %s -> mod_dump: %u bytes, %u reads, starts with NUCC: %s%s%s",
               n, path, d.maxEnd, d.reads, nucc ? "yes (decrypted OK)" : "NO",
               holes ? ", skipped bytes left as zeros: " : "", holes ? std::to_string(holes).c_str() : "");
    t_Dump = ThreadDump{};
}

void WriteDumpAt(uint32_t pos, const void* src, uint32_t len) {
    ThreadDump& d = t_Dump;
    if (pos == 0 && len >= 4 && !d.haveHead) {
        std::memcpy(d.head, src, 4);
        d.haveHead = true;
    }
    LARGE_INTEGER li;
    li.QuadPart = pos;
    DWORD wrote = 0;
    if (!SetFilePointerEx(d.file, li, nullptr, FILE_BEGIN) || !WriteFile(d.file, src, len, &wrote, nullptr) || wrote != len) {
        d.failed = true;
        return;
    }
    d.written += len;
    d.maxEnd = std::max<uint32_t>(d.maxEnd, pos + len);
    ++d.reads;
}

// ---------------------------------------------------------------------------- hooks

uint32_t __fastcall hk_StreamRead(void* reader, void* dst, uint32_t n) {
    if (s_ActiveDumps.load(std::memory_order_relaxed) == 0 || t_Dump.reader != reader || t_Dump.failed) {
        return oStreamRead(reader, dst, n);
    }
    const uint32_t pos = *static_cast<const uint32_t*>(reader);
    const uint32_t got = oStreamRead(reader, dst, n);
    if (got > 0 && dst) WriteDumpAt(pos, dst, got);
    return got;
}

uintptr_t __fastcall hk_XfbinParse(void* xfb, void* src) {
    char path[320];
    bool dumping = false;
    if (xfb && ReadGamePathSeh(xfb, path, sizeof(path))) {
        if (!s_FirstParseLogged.exchange(true, std::memory_order_relaxed)) {
            LogNetcode("[FileDump] Parser hook works (first file seen: %s).", path);
        }
        if (MatchesFilter(path)) {
            dumping = BeginDump(xfb, path);
        }
    }
    const uintptr_t rc = oXfbinParse(xfb, src);
    if (dumping) EndDump(path);
    return rc;
}

bool InstallOne(const char* name, uintptr_t rva, const uint8_t* prologue, size_t len, LPVOID detour, LPVOID* original) {
    const uintptr_t va = g_BaseAddress + rva;
    if (std::memcmp(reinterpret_cast<const void*>(va), prologue, len) != 0) {
        LogNetcode("[ERROR] Prologue mismatch for %s @ VA 0x%llX! Skipping.", name, static_cast<unsigned long long>(va));
        return false;
    }
    if (MH_CreateHook(reinterpret_cast<LPVOID>(va), detour, original) != MH_OK ||
        MH_EnableHook(reinterpret_cast<LPVOID>(va)) != MH_OK) {
        LogNetcode("[ERROR] Failed to hook %s @ VA 0x%llX", name, static_cast<unsigned long long>(va));
        return false;
    }
    LogNetcode("[Hook] Installed %-43s @ VA 0x%llX (RVA 0x%07llX)", name,
               static_cast<unsigned long long>(va), static_cast<unsigned long long>(rva));
    return true;
}

} // namespace

void InstallFileModHooks(int* pInstalledCount, int* pExpectedCount) noexcept {
    if (!g_BaseAddress) return;

    wchar_t exePath[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    s_GameDir = exePath;
    const size_t slash = s_GameDir.find_last_of(L"\\/");
    s_GameDir = (slash != std::wstring::npos) ? s_GameDir.substr(0, slash) : L".";

    LoadDumpFilters();
    if (!s_DumpEnabled) {
        LogNetcode("[FileDump] OFF (no mod_dump_filter.txt next to NSUNSC.exe).");
        return;
    }

    std::string list;
    for (const auto& f : s_DumpFilters) {
        if (!list.empty()) list += ", ";
        list += f;
    }
    if (pExpectedCount) *pExpectedCount += 2;
    const bool okRead  = InstallOne("Stream::Read (FileDump)", kRva_StreamRead, kPrologue_StreamRead, sizeof(kPrologue_StreamRead),
                                    reinterpret_cast<LPVOID>(&hk_StreamRead), reinterpret_cast<LPVOID*>(&oStreamRead));
    const bool okParse = okRead && InstallOne("nuccXfbin::Parse (FileDump)", kRva_XfbinParse, kPrologue_XfbinParse,
                                              sizeof(kPrologue_XfbinParse), reinterpret_cast<LPVOID>(&hk_XfbinParse),
                                              reinterpret_cast<LPVOID*>(&oXfbinParse));
    if (pInstalledCount) *pInstalledCount += (okRead ? 1 : 0) + (okParse ? 1 : 0);
    LogNetcode("[FileDump] %s. Files whose path contains: %s -> saved decrypted to mod_dump\\ when the game loads them.",
               okParse ? "ON" : "FAILED (see errors above)", list.c_str());
}

} // namespace StormInternal

#include "netcode_internal.h"
#include "MinHook.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstring>
#include <new>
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
//
// [FileMod] Loose-file replacement (step 2)
// Every file found under <game>\mods\ (same relative path as in the game, e.g.
// mods\data\spc\2sskspl2_fin01.xfbin) is used INSTEAD of the archive's copy: while the game parses that path,
// the stream reads (and the end-of-file check, RVA 0x132D6A0, which otherwise compares with the archive file's
// size) are answered from the loose file in memory. The archives are never touched; delete the file from mods\
// to get the original back. The loose file must be a decrypted xfbin (starts with "NUCC"), e.g. an edited
// copy of a file from mod_dump\.
// ============================================================================

namespace StormInternal {

namespace {

constexpr uintptr_t kRva_XfbinParse = 0x1286860;
constexpr uintptr_t kRva_StreamRead = 0x132D6F0;
constexpr uintptr_t kRva_StreamEof  = 0x132D6A0; // eof(reader): source size == [reader + 0] && source finished
constexpr size_t    kXfbin_PathPtr  = 0x1D0;
constexpr size_t    kXfbin_Reader   = 0x20;

constexpr uint8_t kPrologue_XfbinParse[] = { 0x48, 0x89, 0x5C, 0x24, 0x18, 0x55, 0x56, 0x57, 0x48, 0x83, 0xEC, 0x40 };
constexpr uint8_t kPrologue_StreamRead[] = { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10,
                                             0x48, 0x89, 0x74, 0x24, 0x18, 0x57 };
constexpr uint8_t kPrologue_StreamEof[]  = { 0x40, 0x53, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B, 0xD9, 0x48, 0x8B, 0x49, 0x18 };

using fnXfbinParse_t = uintptr_t(__fastcall*)(void* xfb, void* src);
using fnStreamRead_t = uint32_t(__fastcall*)(void* reader, void* dst, uint32_t n);
using fnStreamEof_t  = int32_t(__fastcall*)(void* reader);

fnXfbinParse_t oXfbinParse = nullptr;
fnStreamRead_t oStreamRead = nullptr;
fnStreamEof_t  oStreamEof  = nullptr;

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

// [FileMod] loose replacement files (lower-case relative paths, backslashes) and the per-thread active one.
std::vector<std::wstring> s_ModFiles;
bool                      s_ReplaceEnabled = false;
bool                      s_DrainEnabled = false; // mod_drain.txt next to NSUNSC.exe (see DrainOriginal)
std::atomic<int>          s_ActiveReplaces{0};
std::atomic<uint32_t>     s_ReplacesUsed{0};

struct ThreadReplace {
    void*    reader = nullptr;
    uint8_t* data   = nullptr;
    uint32_t size   = 0;
    bool     drained = false; // the archive's own stream was read to the end (see DrainOriginal)
};
thread_local ThreadReplace t_Replace;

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

std::wstring ToLowerW(std::wstring s) {
    for (wchar_t& c : s) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
    }
    return s;
}

void ScanModFolder(const std::wstring& dirAbs, const std::wstring& rel, int depth) {
    if (depth > 12 || s_ModFiles.size() >= 10000) return;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((dirAbs + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        const std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        const std::wstring childRel = rel.empty() ? name : rel + L"\\" + name;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            ScanModFolder(dirAbs + L"\\" + name, childRel, depth + 1);
        } else {
            s_ModFiles.push_back(ToLowerW(childRel));
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

bool IsModFile(const std::wstring& relLower) {
    return std::binary_search(s_ModFiles.begin(), s_ModFiles.end(), relLower);
}

// Reads <game>\mods\<rel> into a new[] buffer. Only decrypted xfbin files ("NUCC") are accepted.
uint8_t* LoadModFile(const std::wstring& rel, uint32_t* outSize) {
    *outSize = 0;
    const std::wstring full = s_GameDir + L"\\mods\\" + rel;
    HANDLE f = CreateFileW(full.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return nullptr;
    LARGE_INTEGER size{};
    uint8_t* buf = nullptr;
    if (GetFileSizeEx(f, &size) && size.QuadPart >= 16 && size.QuadPart < (256LL << 20)) {
        buf = new (std::nothrow) uint8_t[static_cast<size_t>(size.QuadPart)];
        DWORD got = 0;
        if (buf && (!ReadFile(f, buf, static_cast<DWORD>(size.QuadPart), &got, nullptr) || got != static_cast<DWORD>(size.QuadPart) ||
                    std::memcmp(buf, "NUCC", 4) != 0)) {
            delete[] buf;
            buf = nullptr;
        }
    }
    CloseHandle(f);
    if (buf) *outSize = static_cast<uint32_t>(size.QuadPart);
    return buf;
}

bool BeginReplace(void* xfb, const char* path) {
    if (!s_ReplaceEnabled || t_Replace.reader != nullptr) return false;
    std::wstring rel = ToLowerW(RelativeDumpPath(path));
    if (!IsModFile(rel)) return false;
    uint32_t size = 0;
    uint8_t* data = LoadModFile(rel, &size);
    if (!data) {
        LogNetcode("[FileMod] mods\\%ls exists but is not a readable decrypted xfbin (must start with NUCC) -> game's own file used.",
                   rel.c_str());
        return false;
    }
    t_Replace.reader = reinterpret_cast<uint8_t*>(xfb) + kXfbin_Reader;
    t_Replace.data   = data;
    t_Replace.size   = size;
    s_ActiveReplaces.fetch_add(1, std::memory_order_acq_rel);
    const uint32_t n = s_ReplacesUsed.fetch_add(1, std::memory_order_relaxed) + 1;
    if (n <= 200) {
        LogNetcode("[FileMod] #%u %s -> using mods\\%ls (%u bytes) instead of the game's file.", n, path, rel.c_str(), size);
    }
    return true;
}

void EndReplace() {
    delete[] t_Replace.data;
    t_Replace = ThreadReplace{};
    s_ActiveReplaces.fetch_sub(1, std::memory_order_acq_rel);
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

// The archive's stream is fed asynchronously (decrypt / decompress). The game always reads it to the end before
// closing it; if we answer from our own buffer and leave it unread, it is closed while still being filled, which
// corrupts the heap (crash later at a random place, ntdll c0000374 or NSUNSC +0x12E0Dxx). So read it all first.
//
// The game's read waits until it got ALL n bytes, so asking past the end of the file hangs the game. The size is
// asked from the stream's source (vtable slot 6, the same call the game's IsEof makes), after a first 16-byte read
// (the game's own first read: the header). Test switch: only done when mod_drain.txt exists next to NSUNSC.exe.
void DrainOriginal(void* reader) {
    std::vector<uint8_t> scratch(64 * 1024);
    uint32_t* pPos = static_cast<uint32_t*>(reader);
    const uint32_t start = *pPos;
    if (oStreamRead(reader, scratch.data(), 16) == 16) {
        void* source = *reinterpret_cast<void**>(static_cast<uint8_t*>(reader) + 0x18);
        using fnSize_t = uint32_t(__fastcall*)(void*);
        const fnSize_t sizeOf = reinterpret_cast<fnSize_t>((*reinterpret_cast<void***>(source))[6]);
        const uint32_t size = sizeOf(source);
        LogNetcode("[FileMod] draining original stream: %u bytes...", size);
        while (size < (512u << 20) && *pPos < size) {
            const uint32_t want = std::min<uint32_t>(size - *pPos, static_cast<uint32_t>(scratch.size()));
            if (oStreamRead(reader, scratch.data(), want) != want) break;
        }
    }
    LogNetcode("[FileMod] original stream drained: %u bytes.", *pPos - start);
    *pPos = start;
}

uint32_t __fastcall hk_StreamRead(void* reader, void* dst, uint32_t n) {
    if (s_ActiveReplaces.load(std::memory_order_relaxed) != 0 && t_Replace.reader == reader) {
        if (s_DrainEnabled && !t_Replace.drained) {
            t_Replace.drained = true;
            DrainOriginal(reader);
        }
        uint32_t* pPos = static_cast<uint32_t*>(reader);
        const uint32_t pos = *pPos;
        if (pos >= t_Replace.size || !dst) return 0;
        const uint32_t cnt = std::min<uint32_t>(n, t_Replace.size - pos);
        std::memcpy(dst, t_Replace.data + pos, cnt);
        *pPos = pos + cnt;
        return cnt;
    }
    if (s_ActiveDumps.load(std::memory_order_relaxed) == 0 || t_Dump.reader != reader || t_Dump.failed) {
        return oStreamRead(reader, dst, n);
    }
    const uint32_t pos = *static_cast<const uint32_t*>(reader);
    const uint32_t got = oStreamRead(reader, dst, n);
    if (got > 0 && dst) WriteDumpAt(pos, dst, got);
    return got;
}

int32_t __fastcall hk_StreamEof(void* reader) {
    if (s_ActiveReplaces.load(std::memory_order_relaxed) != 0 && t_Replace.reader == reader) {
        return (*static_cast<const uint32_t*>(reader) >= t_Replace.size) ? 1 : 0;
    }
    return oStreamEof(reader);
}

uintptr_t __fastcall hk_XfbinParse(void* xfb, void* src) {
    char path[320];
    bool dumping   = false;
    bool replacing = false;
    if (xfb && ReadGamePathSeh(xfb, path, sizeof(path))) {
        if (!s_FirstParseLogged.exchange(true, std::memory_order_relaxed)) {
            LogNetcode("[FileDump] Parser hook works (first file seen: %s).", path);
        }
        replacing = BeginReplace(xfb, path);
        if (!replacing && s_DumpEnabled && MatchesFilter(path)) {
            dumping = BeginDump(xfb, path);
        }
    }
    const uintptr_t rc = oXfbinParse(xfb, src);
    if (replacing) EndReplace();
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
    ScanModFolder(s_GameDir + L"\\mods", L"", 0);
    std::sort(s_ModFiles.begin(), s_ModFiles.end());
    s_ReplaceEnabled = !s_ModFiles.empty();
    s_DrainEnabled = GetFileAttributesW((s_GameDir + L"\\mod_drain.txt").c_str()) != INVALID_FILE_ATTRIBUTES;
    if (s_ReplaceEnabled) {
        LogNetcode("[FileMod] Drain of original streams: %s.", s_DrainEnabled ? "ON (mod_drain.txt)" : "OFF");
    }

    if (!s_DumpEnabled) {
        LogNetcode("[FileDump] OFF (no mod_dump_filter.txt next to NSUNSC.exe).");
    }
    if (!s_ReplaceEnabled) {
        LogNetcode("[FileMod] OFF (no files in the mods folder next to NSUNSC.exe).");
    }
    if (!s_DumpEnabled && !s_ReplaceEnabled) return;

    if (pExpectedCount) *pExpectedCount += 3;
    const bool okRead  = InstallOne("Stream::Read (FileDump/FileMod)", kRva_StreamRead, kPrologue_StreamRead, sizeof(kPrologue_StreamRead),
                                    reinterpret_cast<LPVOID>(&hk_StreamRead), reinterpret_cast<LPVOID*>(&oStreamRead));
    const bool okEof   = okRead && InstallOne("Stream::IsEof (FileMod)", kRva_StreamEof, kPrologue_StreamEof, sizeof(kPrologue_StreamEof),
                                              reinterpret_cast<LPVOID>(&hk_StreamEof), reinterpret_cast<LPVOID*>(&oStreamEof));
    const bool okParse = okEof && InstallOne("nuccXfbin::Parse (FileDump/FileMod)", kRva_XfbinParse, kPrologue_XfbinParse,
                                             sizeof(kPrologue_XfbinParse), reinterpret_cast<LPVOID>(&hk_XfbinParse),
                                             reinterpret_cast<LPVOID*>(&oXfbinParse));
    if (pInstalledCount) *pInstalledCount += (okRead ? 1 : 0) + (okEof ? 1 : 0) + (okParse ? 1 : 0);
    if (!okParse) {
        s_DumpEnabled = false;
        s_ReplaceEnabled = false;
        LogNetcode("[FileDump] [FileMod] FAILED to install (see errors above) -> both OFF, the game runs unchanged.");
        return;
    }
    if (s_DumpEnabled) {
        std::string list;
        for (const auto& f : s_DumpFilters) {
            if (!list.empty()) list += ", ";
            list += f;
        }
        LogNetcode("[FileDump] ON. Files whose path contains: %s -> saved decrypted to mod_dump\\ when the game loads them.", list.c_str());
    }
    if (s_ReplaceEnabled) {
        LogNetcode("[FileMod] ON: %u file(s) in mods\\ replace the game's copies:", static_cast<unsigned>(s_ModFiles.size()));
        for (size_t i = 0; i < s_ModFiles.size() && i < 50; ++i) {
            LogNetcode("[FileMod]   mods\\%ls", s_ModFiles[i].c_str());
        }
    }
}

} // namespace StormInternal

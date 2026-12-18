#include "netcode_internal.h"

#include <winhttp.h>
#include <bcrypt.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

// ============================================================================
// [Update] Auto-update from the GitHub Releases of the repository this DLL was built from
//
// - The GitHub Actions workflow bakes the release tag (STORM_MOD_VERSION, e.g. "11") and the repository
//   (STORM_UPDATE_REPO, e.g. "Geralbt/Storm-Connections-...") into release builds. Builds made from a normal push
//   (no tag) are "test builds": they only log that a newer release exists and never replace themselves, so the
//   author can test freely.
// - ~8 s after start a background thread asks api.github.com for the latest release. If its tag is newer, it
//   downloads d3dcompiler_47.dll + d3dcompiler_47.dll.sha256 from that release, checks size / "MZ" / SHA-256,
//   renames the running DLL to d3dcompiler_47.dll.old (Windows allows renaming a loaded DLL) and puts the new one
//   in its place. The new version is used from the next game start. Nothing of the game is touched.
// - Safety net: mod_update_state.ini counts starts of a freshly installed version. A start counts as "fine" after
//   60 s of running. If the new version is started 3 times without ever running 60 s (crash at start-up), the
//   previous DLL (.old) is put back and that version is remembered as bad (not installed again).
// - Game files: everything in the repository folder game_files\ (only below mods\ and mod_overlay\, plus the files of
//   the additional character, see kExtraGameFiles) is published with the release (see SyncGameFiles) and copied into
//   the game folder, so new animations / pictures reach everybody too. A file the running game keeps open is stored as
//   *.pending and put in place at the next start, before the game opens it.
// - netcode_config.ini [General] AutoUpdate = 0 turns automatic installation off (the check is still logged).
// - Every game start shows the running version at the top of the screen for a few seconds (ShowVersion = 0 in
//   [General] hides it); after a download the player is asked to restart the game.
// ============================================================================

#ifndef WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY
#define WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY 4 // Windows 8.1+: use the system proxy settings (falls back to default below)
#endif

#ifndef STORM_MOD_VERSION
#define STORM_MOD_VERSION ""
#endif
#ifndef STORM_UPDATE_REPO
#define STORM_UPDATE_REPO ""
#endif

namespace StormInternal {

namespace {

constexpr char  kModVersion[]     = STORM_MOD_VERSION;
constexpr char  kUpdateRepo[]     = STORM_UPDATE_REPO;
constexpr DWORD kStartDelayMs     = 8000;
constexpr DWORD kStableAfterMs    = 60000;
constexpr int   kMaxUnstableBoots = 3;
constexpr size_t kMaxJsonBytes    = 4u * 1024u * 1024u;
constexpr size_t kMaxDllBytes     = 32u * 1024u * 1024u;
constexpr size_t kMinDllBytes     = 64u * 1024u;
constexpr wchar_t kAssetDll[]     = L"d3dcompiler_47.dll";
constexpr wchar_t kAssetSha[]     = L"d3dcompiler_47.dll.sha256";
constexpr wchar_t kStateSection[] = L"Update";

// On-screen messages (Russian; \u escapes so the source encoding does not matter).
const wchar_t kToastUpdatedA[] = L"\u041c\u043e\u0434 Storm \u043e\u0431\u043d\u043e\u0432\u043b\u0451\u043d \u0434\u043e \u0432\u0435\u0440\u0441\u0438\u0438 ";
const wchar_t kToastUpdatedB[] = L".\n\u041f\u043e\u0436\u0430\u043b\u0443\u0439\u0441\u0442\u0430, \u043f\u0435\u0440\u0435\u0437\u0430\u0439\u0434\u0438\u0442\u0435 \u0432 \u0438\u0433\u0440\u0443, \u0447\u0442\u043e\u0431\u044b \u043e\u043d\u0430 \u0437\u0430\u0440\u0430\u0431\u043e\u0442\u0430\u043b\u0430.";
const wchar_t kToastFilesA[] = L"\u0417\u0430\u0433\u0440\u0443\u0436\u0435\u043d\u044b \u043d\u043e\u0432\u044b\u0435 \u0444\u0430\u0439\u043b\u044b \u043c\u043e\u0434\u043e\u0432: ";
const wchar_t kToastFilesB[] = L".\n\u041f\u043e\u0436\u0430\u043b\u0443\u0439\u0441\u0442\u0430, \u043f\u0435\u0440\u0435\u0437\u0430\u0439\u0434\u0438\u0442\u0435 \u0432 \u0438\u0433\u0440\u0443, \u0447\u0442\u043e\u0431\u044b \u043e\u043d\u0438 \u0437\u0430\u0440\u0430\u0431\u043e\u0442\u0430\u043b\u0438.";
const wchar_t kToastRunningA[] = L"\u041c\u043e\u0434 Storm \u043e\u0431\u043d\u043e\u0432\u043b\u0451\u043d: \u0440\u0430\u0431\u043e\u0442\u0430\u0435\u0442 \u0432\u0435\u0440\u0441\u0438\u044f ";
const wchar_t kToastRollbackA[] = L"\u0412\u0435\u0440\u0441\u0438\u044f ";
const wchar_t kToastRollbackB[] = L" \u043d\u0435 \u0437\u0430\u043f\u0443\u0441\u0442\u0438\u043b\u0430\u0441\u044c, \u0432\u043e\u0437\u0432\u0440\u0430\u0449\u0435\u043d\u0430 \u043f\u0440\u043e\u0448\u043b\u0430\u044f.\n\u041f\u0435\u0440\u0435\u0437\u0430\u043f\u0443\u0441\u0442\u0438\u0442\u0435 \u0438\u0433\u0440\u0443.";
const wchar_t kToastVersionA[] = L"\u041c\u043e\u0434 Storm: \u0432\u0435\u0440\u0441\u0438\u044f ";
const wchar_t kToastTestBuild[] = L"\u041c\u043e\u0434 Storm: \u0442\u0435\u0441\u0442\u043e\u0432\u0430\u044f \u0441\u0431\u043e\u0440\u043a\u0430\n(\u0441\u0430\u043c\u0430 \u043d\u0435 \u043e\u0431\u043d\u043e\u0432\u043b\u044f\u0435\u0442\u0441\u044f)";

std::wstring s_DllPath;
std::wstring s_Dir;
std::wstring s_StatePath;
std::wstring s_ConfigPath;
bool         s_AutoInstall   = true;
bool         s_ShowVersion   = true;  // netcode_config.ini [General] ShowVersion (start message)
bool         s_PendingVerify = false;
ULONGLONG    s_StartTick     = 0;

std::wstring Widen(const std::string& s) {
    std::wstring w;
    w.reserve(s.size());
    for (unsigned char c : s) w.push_back(static_cast<wchar_t>(c)); // tags / URLs are ASCII
    return w;
}

std::string Narrow(const std::wstring& w) {
    std::string s;
    s.reserve(w.size());
    for (wchar_t c : w) s.push_back((c >= 0x20 && c < 0x7F) ? static_cast<char>(c) : '?');
    return s;
}

// ---- state file ---------------------------------------------------------------------------------------------------
std::wstring StateGet(const wchar_t* key) {
    wchar_t buf[256] = {};
    GetPrivateProfileStringW(kStateSection, key, L"", buf, 256, s_StatePath.c_str());
    return buf;
}

int StateGetInt(const wchar_t* key, int def) {
    return static_cast<int>(GetPrivateProfileIntW(kStateSection, key, def, s_StatePath.c_str()));
}

void StateSet(const wchar_t* key, const std::wstring& value) {
    WritePrivateProfileStringW(kStateSection, key, value.c_str(), s_StatePath.c_str());
}

void StateSetInt(const wchar_t* key, int value) {
    StateSet(key, std::to_wstring(value));
}

// ---- versions -----------------------------------------------------------------------------------------------------
// "v11.2" -> {11, 2}; anything without a leading number -> {} (not a release version).
std::vector<int> ParseVersion(const std::string& s) {
    size_t i = 0;
    while (i < s.size() && (s[i] == 'v' || s[i] == 'V' || s[i] == ' ')) ++i;
    std::vector<int> out;
    int cur = -1;
    for (; i < s.size(); ++i) {
        const char c = s[i];
        if (c >= '0' && c <= '9') {
            cur = (cur < 0 ? 0 : cur) * 10 + (c - '0');
            if (cur > 100000000) return {};
        } else if (c == '.') {
            if (cur < 0) return {};
            out.push_back(cur);
            cur = -1;
        } else {
            break;
        }
    }
    if (cur >= 0) out.push_back(cur);
    return out;
}

int CompareVersions(const std::vector<int>& a, const std::vector<int>& b) {
    const size_t n = a.size() > b.size() ? a.size() : b.size();
    for (size_t i = 0; i < n; ++i) {
        const int x = i < a.size() ? a[i] : 0;
        const int y = i < b.size() ? b[i] : 0;
        if (x != y) return x < y ? -1 : 1;
    }
    return 0;
}

// ---- tiny JSON helpers (GitHub release object) ---------------------------------------------------------------------
size_t SkipWs(const std::string& j, size_t p) {
    while (p < j.size() && (j[p] == ' ' || j[p] == '\t' || j[p] == '\r' || j[p] == '\n')) ++p;
    return p;
}

// Finds the next  "key" : "value"  at or after 'from'. Returns false if there is none.
bool JsonStringAfter(const std::string& j, const char* key, size_t from, std::string* value, size_t* endPos) {
    const std::string pat = std::string("\"") + key + "\"";
    size_t p = from;
    for (;;) {
        p = j.find(pat, p);
        if (p == std::string::npos) return false;
        size_t q = SkipWs(j, p + pat.size());
        if (q >= j.size() || j[q] != ':') {
            p += pat.size();
            continue;
        }
        q = SkipWs(j, q + 1);
        if (q >= j.size() || j[q] != '"') {
            p += pat.size();
            continue;
        }
        ++q;
        std::string v;
        while (q < j.size() && j[q] != '"') {
            if (j[q] == '\\' && q + 1 < j.size()) {
                ++q;
                const char e = j[q];
                v.push_back(e == 'n' ? '\n' : (e == 't' ? '\t' : e));
            } else {
                v.push_back(j[q]);
            }
            ++q;
        }
        if (q >= j.size()) return false;
        *value  = v;
        *endPos = q + 1;
        return true;
    }
}

// browser_download_url of the release asset called 'name' (searched inside "assets").
bool FindAssetUrl(const std::string& j, const std::wstring& name, std::string* url) {
    const size_t assets = j.find("\"assets\"");
    if (assets == std::string::npos) return false;
    const std::string want = Narrow(name);
    size_t p = assets;
    std::string v;
    size_t end = 0;
    while (JsonStringAfter(j, "name", p, &v, &end)) {
        if (v == want) {
            std::string u;
            size_t e2 = 0;
            if (JsonStringAfter(j, "browser_download_url", end, &u, &e2)) {
                *url = u;
                return true;
            }
            return false;
        }
        p = end;
    }
    return false;
}

// ---- HTTPS (WinHTTP: uses the Windows proxy settings, follows GitHub's redirect to its download host) -----------
struct HttpResult {
    bool        ok     = false;
    DWORD       status = 0;
    DWORD       error  = 0;
    std::string body;
};

HttpResult HttpGet(const std::string& url, size_t maxBytes, bool githubApi) {
    HttpResult r;
    const std::wstring wurl = Widen(url);
    wchar_t host[256]  = {};
    wchar_t path[4096] = {};
    wchar_t extra[2048] = {};
    URL_COMPONENTS uc = {};
    uc.dwStructSize      = sizeof(uc);
    uc.lpszHostName      = host;
    uc.dwHostNameLength  = 256;
    uc.lpszUrlPath       = path;
    uc.dwUrlPathLength   = 4096;
    uc.lpszExtraInfo     = extra;
    uc.dwExtraInfoLength = 2048;
    if (!WinHttpCrackUrl(wurl.c_str(), 0, 0, &uc)) {
        r.error = GetLastError();
        return r;
    }
    const std::wstring object = std::wstring(path) + extra;

    HINTERNET session = WinHttpOpen(L"StormNetcodeUpdater/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME,
                                    WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) {
        session = WinHttpOpen(L"StormNetcodeUpdater/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME,
                              WINHTTP_NO_PROXY_BYPASS, 0);
    }
    if (!session) {
        r.error = GetLastError();
        return r;
    }
    WinHttpSetTimeouts(session, 10000, 10000, 15000, 30000);

    HINTERNET connect = WinHttpConnect(session, host, uc.nPort, 0);
    HINTERNET request = nullptr;
    if (connect) {
        request = WinHttpOpenRequest(connect, L"GET", object.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                     (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0);
    }
    if (request) {
        const wchar_t* headers = githubApi ? L"Accept: application/vnd.github+json\r\nX-GitHub-Api-Version: 2022-11-28\r\n"
                                           : L"Accept: application/octet-stream\r\n";
        if (WinHttpSendRequest(request, headers, static_cast<DWORD>(-1L), WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
            WinHttpReceiveResponse(request, nullptr)) {
            DWORD status = 0;
            DWORD len    = sizeof(status);
            WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &status,
                                &len, WINHTTP_NO_HEADER_INDEX);
            r.status = status;
            bool tooBig = false;
            for (;;) {
                DWORD avail = 0;
                if (!WinHttpQueryDataAvailable(request, &avail)) {
                    r.error = GetLastError();
                    break;
                }
                if (avail == 0) {
                    r.ok = (status == 200);
                    break;
                }
                if (r.body.size() + avail > maxBytes) {
                    tooBig = true;
                    break;
                }
                const size_t old = r.body.size();
                r.body.resize(old + avail);
                DWORD read = 0;
                if (!WinHttpReadData(request, &r.body[old], avail, &read)) {
                    r.error = GetLastError();
                    r.body.resize(old);
                    break;
                }
                r.body.resize(old + read);
            }
            if (tooBig) {
                r.ok    = false;
                r.error = ERROR_FILE_TOO_LARGE;
            }
        } else {
            r.error = GetLastError();
        }
    } else {
        r.error = GetLastError();
    }
    if (request) WinHttpCloseHandle(request);
    if (connect) WinHttpCloseHandle(connect);
    WinHttpCloseHandle(session);
    return r;
}

// ---- SHA-256 (BCrypt) ---------------------------------------------------------------------------------------------
bool Sha256Hex(const std::string& data, std::string* hex) {
    BCRYPT_ALG_HANDLE  alg  = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    UCHAR digest[32] = {};
    bool ok = BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0));
    if (ok) ok = BCRYPT_SUCCESS(BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0));
    if (ok) {
        ok = BCRYPT_SUCCESS(BCryptHashData(hash, reinterpret_cast<PUCHAR>(const_cast<char*>(data.data())), static_cast<ULONG>(data.size()), 0));
    }
    if (ok) ok = BCRYPT_SUCCESS(BCryptFinishHash(hash, digest, sizeof(digest), 0));
    if (hash) BCryptDestroyHash(hash);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    if (!ok) return false;
    static const char kHex[] = "0123456789abcdef";
    hex->clear();
    for (UCHAR b : digest) {
        hex->push_back(kHex[b >> 4]);
        hex->push_back(kHex[b & 15]);
    }
    return true;
}

// First 64 hex characters of a ".sha256" file ("<hash>  d3dcompiler_47.dll"), lower-case.
std::string FirstSha256(const std::string& text) {
    std::string out;
    for (char c : text) {
        if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
        if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
            out.push_back(c);
            if (out.size() == 64) return out;
        } else if (!out.empty()) {
            out.clear();
        }
    }
    return {};
}

bool WriteWholeFile(const std::wstring& path, const std::string& data) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const bool ok = WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &written, nullptr) && written == data.size() &&
                    FlushFileBuffers(h);
    CloseHandle(h);
    if (!ok) DeleteFileW(path.c_str());
    return ok;
}

// ---- the update itself ---------------------------------------------------------------------------------------------
// Downloads, checks and puts in place the DLL of release 'tag'.
bool InstallDll(const std::string& json, const std::string& tag) {
    std::string dllUrl;
    std::string shaUrl;
    if (!FindAssetUrl(json, kAssetDll, &dllUrl) || !FindAssetUrl(json, kAssetSha, &shaUrl)) {
        LogNetcode("[Update] Release %s has no d3dcompiler_47.dll + .sha256 yet (still building?). Will try again next start.", tag.c_str());
        return false;
    }
    const HttpResult sha = HttpGet(shaUrl, 4096, false);
    const std::string expected = sha.ok ? FirstSha256(sha.body) : std::string();
    if (expected.empty()) {
        LogNetcode("[Update] Could not download the checksum of release %s (HTTP %lu, error %lu).", tag.c_str(), sha.status, sha.error);
        return false;
    }
    const HttpResult dll = HttpGet(dllUrl, kMaxDllBytes, false);
    if (!dll.ok) {
        LogNetcode("[Update] Could not download release %s (HTTP %lu, error %lu).", tag.c_str(), dll.status, dll.error);
        return false;
    }
    std::string actual;
    if (dll.body.size() < kMinDllBytes || dll.body[0] != 'M' || dll.body[1] != 'Z' || !Sha256Hex(dll.body, &actual) || actual != expected) {
        LogNetcode("[Update] Download of release %s failed the check (size %zu, sha256 %s, expected %s); not installed.", tag.c_str(),
                   dll.body.size(), actual.empty() ? "?" : actual.c_str(), expected.c_str());
        return false;
    }

    const std::wstring newPath = s_DllPath + L".new";
    const std::wstring oldPath = s_DllPath + L".old";
    if (!WriteWholeFile(newPath, dll.body)) {
        LogNetcode("[Update] Cannot write %ls (error %lu: no write access to the game folder?).", newPath.c_str(), GetLastError());
        return false;
    }
    if (!MoveFileExW(s_DllPath.c_str(), oldPath.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        LogNetcode("[Update] Cannot rename the running DLL (error %lu); release %s not installed.", GetLastError(), tag.c_str());
        DeleteFileW(newPath.c_str());
        return false;
    }
    if (!MoveFileExW(newPath.c_str(), s_DllPath.c_str(), 0)) {
        const DWORD e = GetLastError();
        MoveFileExW(oldPath.c_str(), s_DllPath.c_str(), 0);
        DeleteFileW(newPath.c_str());
        LogNetcode("[Update] Cannot put the new DLL in place (error %lu); kept %s.", e, kModVersion);
        return false;
    }
    StateSet(L"Installed", Widen(tag));
    StateSet(L"Previous", Widen(kModVersion));
    StateSetInt(L"Boots", 0);
    StateSetInt(L"Verified", 0);
    LogNetcode("[Update] Installed release %s (was %s, %zu bytes, sha256 OK). It is used from the next game start; the old DLL is kept as d3dcompiler_47.dll.old.",
               tag.c_str(), kModVersion, dll.body.size());
    return true;
}

// ---- game files (mods\..., mod_overlay\..., additional character) published with the release ---------------------
// The workflow attaches every file of the repository folder game_files\ as an asset and lists them in
// game_files_manifest.txt:  "<sha256> <size> <asset name> <relative path>". Only paths below mods/ and mod_overlay/
// and the exact names in kExtraGameFiles are accepted. Files this updater installed and the release no longer lists are removed again (only if nobody
// changed them since); the player's own other files in those folders are never touched.
constexpr wchar_t kAssetManifest[]  = L"game_files_manifest.txt";
constexpr size_t  kMaxGameFileBytes = 512u * 1024u * 1024u;

struct GameFile {
    std::string sha;
    uint64_t    size = 0;
    std::string asset;
    std::string rel; // forward slashes
};

// The additional character "Nekros": his archive (the game mounts data/patch/<version>/sound.cpk by itself) and the icon
// list of the character selection, which the game ships as a plain file (the original is kept as *.orig).
constexpr char kNekrosCpk[]    = "data/patch/171/sound.cpk";
constexpr char kSelectIcons[]  = "data/ui/flash/OTHER/charicon_s/charicon_s.gfx";
constexpr char kUninstaller[]  = "UDALIT_MOD.bat"; // next to NSUNSC.exe: the player removes the mod with a double-click
const char* const kExtraGameFiles[] = { kNekrosCpk, kSelectIcons, kUninstaller };

bool SafeRelativePath(const std::string& rel) {
    for (const char* extra : kExtraGameFiles) {
        if (rel == extra) return true;
    }
    if (rel.empty() || rel.size() > 200) return false;
    if (rel.compare(0, 5, "mods/") != 0 && rel.compare(0, 12, "mod_overlay/") != 0) return false;
    if (rel.find("..") != std::string::npos || rel.find("//") != std::string::npos || rel.back() == '/') return false;
    for (char c : rel) {
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' ||
                        c == '/' || c == ' ';
        if (!ok) return false;
    }
    return true;
}

std::wstring LocalPathOf(const std::string& rel) {
    std::wstring w = s_Dir + L"\\";
    for (char c : rel) w.push_back(c == '/' ? L'\\' : static_cast<wchar_t>(static_cast<unsigned char>(c)));
    return w;
}

void CreateParentDirs(const std::wstring& file) {
    for (size_t p = s_Dir.size() + 1; p < file.size(); ++p) {
        if (file[p] == L'\\') CreateDirectoryW(file.substr(0, p).c_str(), nullptr);
    }
}

// SHA-256 of a local file read in 1 MB pieces; false if it does not exist / cannot be read.
bool Sha256OfFile(const std::wstring& path, std::string* hex, uint64_t* size) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    BCRYPT_ALG_HANDLE  alg  = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    bool ok = BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) &&
              BCRYPT_SUCCESS(BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0));
    std::vector<char> buf(1u << 20);
    uint64_t total = 0;
    while (ok) {
        DWORD read = 0;
        if (!ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &read, nullptr)) {
            ok = false;
            break;
        }
        if (read == 0) break;
        total += read;
        ok = BCRYPT_SUCCESS(BCryptHashData(hash, reinterpret_cast<PUCHAR>(buf.data()), read, 0));
    }
    UCHAR digest[32] = {};
    if (ok) ok = BCRYPT_SUCCESS(BCryptFinishHash(hash, digest, sizeof(digest), 0));
    if (hash) BCryptDestroyHash(hash);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    CloseHandle(h);
    if (!ok) return false;
    static const char kHex[] = "0123456789abcdef";
    hex->clear();
    for (UCHAR b : digest) {
        hex->push_back(kHex[b >> 4]);
        hex->push_back(kHex[b & 15]);
    }
    *size = total;
    return true;
}

// Puts files in place that were downloaded while the game had the old ones open. Called before the game opens them.
void ApplyPendingGameFiles() {
    for (const char* rel : kExtraGameFiles) {
        const std::wstring local   = LocalPathOf(rel);
        const std::wstring pending = local + L".pending";
        if (GetFileAttributesW(pending.c_str()) == INVALID_FILE_ATTRIBUTES) continue;
        if (MoveFileExW(pending.c_str(), local.c_str(), MOVEFILE_REPLACE_EXISTING)) {
            LogNetcode("[Update] Game file %s: the version downloaded last time is now in place.", rel);
        } else {
            LogNetcode("[Update] Game file %s: the downloaded version could not be put in place yet (error %lu).", rel, GetLastError());
        }
    }
}

// A file of the game itself: keep the original once, before the first change.
void BackupOriginal(const std::string& rel, const std::wstring& local) {
    if (rel == kSelectIcons) CopyFileW(local.c_str(), (local + L".orig").c_str(), TRUE);
}

// Removes a file that is no longer in the release (or puts the game's original back).
bool RemoveGameFile(const std::string& rel, const std::wstring& local) {
    if (rel == kSelectIcons) {
        const std::wstring orig = local + L".orig";
        if (GetFileAttributesW(orig.c_str()) == INVALID_FILE_ATTRIBUTES) return false;
        return MoveFileExW(orig.c_str(), local.c_str(), MOVEFILE_REPLACE_EXISTING) != 0;
    }
    return DeleteFileW(local.c_str()) != 0;
}

std::vector<GameFile> ParseManifest(const std::string& text) {
    std::vector<GameFile> out;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string::npos) eol = text.size();
        std::string line = text.substr(pos, eol - pos);
        pos = eol + 1;
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        // sha size asset rel...
        const size_t s1 = line.find(' ');
        const size_t s2 = (s1 == std::string::npos) ? s1 : line.find(' ', s1 + 1);
        const size_t s3 = (s2 == std::string::npos) ? s2 : line.find(' ', s2 + 1);
        if (s3 == std::string::npos) continue;
        GameFile f;
        f.sha   = FirstSha256(line.substr(0, s1));
        f.asset = line.substr(s2 + 1, s3 - s2 - 1);
        f.rel   = line.substr(s3 + 1);
        f.size  = std::strtoull(line.substr(s1 + 1, s2 - s1 - 1).c_str(), nullptr, 10);
        if (f.sha.empty() || f.asset.empty() || !SafeRelativePath(f.rel)) {
            LogNetcode("[Update] Game file entry ignored (only mods/..., mod_overlay/... and known extra files): %s", line.c_str());
            continue;
        }
        out.push_back(f);
    }
    return out;
}

// "sha rel" lines of the files this updater installed last time.
std::vector<std::pair<std::string, std::string>> LoadManagedList(const std::wstring& path) {
    std::vector<std::pair<std::string, std::string>> out;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return out;
    std::string text;
    char buf[4096];
    DWORD read = 0;
    while (ReadFile(h, buf, sizeof(buf), &read, nullptr) && read > 0 && text.size() < (1u << 20)) text.append(buf, read);
    CloseHandle(h);
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string::npos) eol = text.size();
        std::string line = text.substr(pos, eol - pos);
        pos = eol + 1;
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        const size_t sp = line.find(' ');
        if (sp == std::string::npos) continue;
        const std::string rel = line.substr(sp + 1);
        if (SafeRelativePath(rel)) out.emplace_back(line.substr(0, sp), rel);
    }
    return out;
}

int SyncGameFiles(const std::string& json, const std::string& tag) {
    const std::wstring listPath = s_Dir + L"\\mod_update_files.txt";
    std::string manifestUrl;
    std::vector<GameFile> files;
    if (FindAssetUrl(json, kAssetManifest, &manifestUrl)) {
        const HttpResult m = HttpGet(manifestUrl, 1u << 20, false);
        if (!m.ok) {
            LogNetcode("[Update] Could not download the game file list of release %s (HTTP %lu, error %lu).", tag.c_str(), m.status, m.error);
            return 0;
        }
        files = ParseManifest(m.body);
    } else {
        // Release without a list (older workflow): leave the game files alone.
        return 0;
    }

    int updated = 0, unchanged = 0, failed = 0, removed = 0;
    std::string newList;
    for (const GameFile& f : files) {
        const std::wstring local = LocalPathOf(f.rel);
        std::string have;
        uint64_t haveSize = 0;
        if (Sha256OfFile(local, &have, &haveSize) && have == f.sha) {
            ++unchanged;
            newList += f.sha + " " + f.rel + "\n";
            DeleteFileW((local + L".pending").c_str()); // an older download is not needed any more
            continue;
        }
        if (Sha256OfFile(local + L".pending", &have, &haveSize) && have == f.sha) {
            ++updated; // already downloaded, waits for the next start
            newList += f.sha + " " + f.rel + "\n";
            continue;
        }
        std::string url;
        if (!FindAssetUrl(json, Widen(f.asset), &url)) {
            LogNetcode("[Update] Release %s lists %s but has no asset %s.", tag.c_str(), f.rel.c_str(), f.asset.c_str());
            ++failed;
            continue;
        }
        const HttpResult d = HttpGet(url, kMaxGameFileBytes, false);
        std::string got;
        if (!d.ok || d.body.size() != f.size || !Sha256Hex(d.body, &got) || got != f.sha) {
            LogNetcode("[Update] Download of %s failed or did not match its checksum (HTTP %lu, %zu bytes).", f.rel.c_str(), d.status, d.body.size());
            ++failed;
            continue;
        }
        CreateParentDirs(local);
        const std::wstring tmp = local + L".download";
        BackupOriginal(f.rel, local);
        bool placed = WriteWholeFile(tmp, d.body);
        if (placed && !MoveFileExW(tmp.c_str(), local.c_str(), MOVEFILE_REPLACE_EXISTING)) {
            const DWORD e = GetLastError();
            // The running game keeps the old file open: ApplyPendingGameFiles puts the new one in place at the next start.
            placed = (f.rel == kNekrosCpk || f.rel == kSelectIcons) &&
                     MoveFileExW(tmp.c_str(), (local + L".pending").c_str(), MOVEFILE_REPLACE_EXISTING);
            if (!placed) SetLastError(e);
        }
        if (!placed) {
            LogNetcode("[Update] Cannot write %s (error %lu).", f.rel.c_str(), GetLastError());
            DeleteFileW(tmp.c_str());
            ++failed;
            continue;
        }
        ++updated;
        newList += f.sha + " " + f.rel + "\n";
        LogNetcode("[Update] Game file %s updated (%zu bytes).", f.rel.c_str(), d.body.size());
    }

    // Files we installed before that the release no longer has: remove them, unless they were changed since.
    for (const auto& old : LoadManagedList(listPath)) {
        bool stillListed = false;
        for (const GameFile& f : files) {
            if (f.rel == old.second) {
                stillListed = true;
                break;
            }
        }
        if (stillListed) continue;
        const std::wstring local = LocalPathOf(old.second);
        std::string have;
        uint64_t haveSize = 0;
        if (Sha256OfFile(local, &have, &haveSize) && have == old.first) {
            if (RemoveGameFile(old.second, local)) {
                ++removed;
                LogNetcode("[Update] Game file %s removed (no longer in the release).", old.second.c_str());
            } else {
                newList += old.first + " " + old.second + "\n"; // in use: try again next time
            }
        }
    }
    WriteWholeFile(listPath, newList);
    LogNetcode("[Update] Game files of release %s: %d updated, %d unchanged, %d removed, %d failed.%s", tag.c_str(), updated, unchanged,
               removed, failed, (updated || removed) ? " Changes are used from the next game start." : "");
    return updated + removed;
}

void CheckForUpdate() {
    const std::string apiUrl = std::string("https://api.github.com/repos/") + kUpdateRepo + "/releases/latest";
    const HttpResult rel = HttpGet(apiUrl, kMaxJsonBytes, true);
    if (!rel.ok) {
        if (rel.status == 404) {
            LogNetcode("[Update] %s has no published release yet.", kUpdateRepo);
        } else {
            LogNetcode("[Update] Could not reach GitHub (HTTP %lu, error %lu). Will try again next start.", rel.status, rel.error);
        }
        return;
    }
    std::string tag;
    size_t end = 0;
    if (!JsonStringAfter(rel.body, "tag_name", 0, &tag, &end) || tag.empty()) {
        LogNetcode("[Update] GitHub answer without a release tag; skipped.");
        return;
    }
    const std::vector<int> latest = ParseVersion(tag);
    const std::vector<int> mine   = ParseVersion(kModVersion);
    if (latest.empty()) {
        LogNetcode("[Update] Latest release '%s' has no version number; skipped.", tag.c_str());
        return;
    }
    if (mine.empty()) {
        LogNetcode("[Update] Release %s exists. This DLL is a test build from Actions: it does not replace itself or your mods\\ files.",
                   tag.c_str());
        return;
    }
    const int cmp = CompareVersions(latest, mine);
    if (cmp < 0) {
        LogNetcode("[Update] This DLL (%s) is newer than the latest release (%s); nothing to do.", kModVersion, tag.c_str());
        return;
    }
    if (Narrow(StateGet(L"Bad")) == tag) {
        LogNetcode("[Update] Release %s was rolled back before (it did not start properly here); not installing it again.", tag.c_str());
        return;
    }
    if (!s_AutoInstall) {
        if (cmp > 0) {
            LogNetcode("[Update] Release %s is available (you have %s). AutoUpdate = 0 in netcode_config.ini -> not installing.", tag.c_str(),
                       kModVersion);
        }
        return;
    }
    bool dllInstalled = false;
    if (cmp > 0) {
        dllInstalled = InstallDll(rel.body, tag);
    } else {
        LogNetcode("[Update] DLL up to date (release %s).", kModVersion);
    }
    const int filesChanged = SyncGameFiles(rel.body, tag);
    if (dllInstalled) {
        ShowModToast((std::wstring(kToastUpdatedA) + Widen(tag) + kToastUpdatedB).c_str(), 20000);
    } else if (filesChanged > 0) {
        ShowModToast((std::wstring(kToastFilesA) + std::to_wstring(filesChanged) + kToastFilesB).c_str(), 20000);
    }
}

DWORD WINAPI UpdaterThread(LPVOID) {
    Sleep(kStartDelayMs);
    CheckForUpdate();

    if (s_PendingVerify) {
        const ULONGLONG elapsed = GetTickCount64() - s_StartTick;
        if (elapsed < kStableAfterMs) Sleep(static_cast<DWORD>(kStableAfterMs - elapsed));
        // Only if the state still describes THIS version (a newer one may have been installed meanwhile).
        if (Narrow(StateGet(L"Installed")) == kModVersion) {
            StateSetInt(L"Verified", 1);
            StateSetInt(L"Boots", 0);
            LogNetcode("[Update] Release %s has run for %lu s without problems -> confirmed.", kModVersion, kStableAfterMs / 1000);
        }
    }
    return 0;
}

// Optional greeting from mod_overlay\start_message.txt (UTF-8, comes with the game files, so the author can change it
// for everybody with a release). Shown above the version line; empty or missing file = no greeting.
std::wstring ReadStartMessage() {
    const std::wstring path = s_Dir + L"\\mod_overlay\\start_message.txt";
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    char  buf[2048];
    DWORD got = 0;
    const BOOL ok = ReadFile(h, buf, sizeof(buf), &got, nullptr);
    CloseHandle(h);
    if (!ok || got == 0) return {};
    std::string text(buf, got);
    if (text.size() >= 3 && static_cast<unsigned char>(text[0]) == 0xEF && static_cast<unsigned char>(text[1]) == 0xBB &&
        static_cast<unsigned char>(text[2]) == 0xBF) {
        text.erase(0, 3); // UTF-8 BOM (Notepad)
    }
    std::string clean;
    for (char c : text) {
        if (c == '\r') continue;
        if (c == '\t') c = ' ';
        if (static_cast<unsigned char>(c) < 0x20 && c != '\n') continue;
        clean.push_back(c);
    }
    while (!clean.empty() && (clean.back() == '\n' || clean.back() == ' ')) clean.pop_back();
    size_t first = 0;
    while (first < clean.size() && (clean[first] == '\n' || clean[first] == ' ')) ++first;
    clean.erase(0, first);
    if (clean.empty()) return {};

    // UTF-8 (what GitHub writes); a file saved as Windows-1251 still shows correctly.
    UINT cp = CP_UTF8;
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, clean.data(), static_cast<int>(clean.size()), nullptr, 0);
    if (n <= 0) {
        cp = 1251;
        n  = MultiByteToWideChar(cp, 0, clean.data(), static_cast<int>(clean.size()), nullptr, 0);
    }
    if (n <= 0) return {};
    std::wstring w(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(cp, 0, clean.data(), static_cast<int>(clean.size()), &w[0], n);
    if (w.size() > 300) w.resize(300);
    return w;
}

// Message at every game start: greeting (if any) + which version runs (ShowVersion = 0 in netcode_config.ini hides it).
// The first start after an automatic update always says so, even with ShowVersion = 0.
void ShowStartToast(bool justUpdated) noexcept {
    if (!justUpdated && !s_ShowVersion) return;
    std::wstring line;
    if (kModVersion[0] == '\0') {
        line = kToastTestBuild;
    } else if (justUpdated) {
        line = std::wstring(kToastRunningA) + Widen(kModVersion);
    } else {
        line = std::wstring(kToastVersionA) + Widen(kModVersion);
    }
    const std::wstring greeting = s_ShowVersion ? ReadStartMessage() : std::wstring();
    if (!greeting.empty()) LogNetcode("[Update] Start message from mod_overlay\\start_message.txt shown (%zu characters).", greeting.size());
    const uint32_t ms = justUpdated ? 10000 : (greeting.empty() ? 6000 : 8000);
    ShowModToast((greeting.empty() ? line : greeting + L"\n" + line).c_str(), ms);
}

} // namespace

// Called first thing in InitializeNetcodeHooks (before any hook), so a version that crashes while starting is counted.
void AutoUpdateBootCheck() noexcept {
    s_StartTick = GetTickCount64();
    wchar_t path[MAX_PATH] = {};
    if (!g_hSelfModule || !GetModuleFileNameW(g_hSelfModule, path, MAX_PATH)) return;
    s_DllPath = path;
    const size_t slash = s_DllPath.find_last_of(L"\\/");
    s_Dir        = (slash != std::wstring::npos) ? s_DllPath.substr(0, slash) : L".";
    s_StatePath  = s_Dir + L"\\mod_update_state.ini";
    s_ConfigPath = s_Dir + L"\\netcode_config.ini";
    s_AutoInstall = GetPrivateProfileIntW(L"General", L"AutoUpdate", 1, s_ConfigPath.c_str()) != 0;
    ApplyPendingGameFiles();

    s_ShowVersion = GetPrivateProfileIntW(L"General", L"ShowVersion", 1, s_ConfigPath.c_str()) != 0;

    const std::string installed = Narrow(StateGet(L"Installed"));
    if (kModVersion[0] == '\0' || installed != kModVersion || StateGetInt(L"Verified", 1) != 0) {
        ShowStartToast(false);
        return;
    }

    const int boots = StateGetInt(L"Boots", 0) + 1;
    StateSetInt(L"Boots", boots);
    if (boots <= kMaxUnstableBoots) {
        s_PendingVerify = true;
        LogNetcode("[Update] Release %s: start %d after the update (confirmed after %lu s of running).", kModVersion, boots, kStableAfterMs / 1000);
        ShowStartToast(boots == 1);
        return;
    }

    // Started kMaxUnstableBoots times without ever running 60 s: put the previous DLL back.
    const std::wstring oldPath = s_DllPath + L".old";
    const std::wstring badPath = s_DllPath + L".bad";
    if (GetFileAttributesW(oldPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        LogNetcode("[Update] Release %s did not run 60 s in %d starts, but there is no d3dcompiler_47.dll.old to go back to.", kModVersion,
                   boots - 1);
        StateSetInt(L"Verified", 1);
        ShowStartToast(false);
        return;
    }
    if (MoveFileExW(s_DllPath.c_str(), badPath.c_str(), MOVEFILE_REPLACE_EXISTING) && MoveFileExW(oldPath.c_str(), s_DllPath.c_str(), 0)) {
        StateSet(L"Bad", Widen(kModVersion));
        StateSet(L"Installed", L"");
        StateSetInt(L"Verified", 1);
        StateSetInt(L"Boots", 0);
        LogNetcode("[Update] Release %s did not run 60 s in %d starts -> the previous DLL is back (from the next start). Bad one kept as d3dcompiler_47.dll.bad.",
                   kModVersion, boots - 1);
        ShowModToast((std::wstring(kToastRollbackA) + Widen(kModVersion) + kToastRollbackB).c_str(), 15000);
    } else {
        LogNetcode("[Update] Rollback of release %s failed (error %lu).", kModVersion, GetLastError());
        ShowStartToast(false);
    }
}

void StartAutoUpdate() noexcept {
    if (kUpdateRepo[0] == '\0' || s_DllPath.empty()) {
        LogNetcode("[Update] OFF (this DLL was not built by the GitHub workflow, it does not know where to look for updates).");
        return;
    }
    LogNetcode("[Update] This DLL: %s | updates from github.com/%s/releases | AutoUpdate = %s", kModVersion[0] ? kModVersion : "test build",
               kUpdateRepo, s_AutoInstall ? "ON" : "OFF (only checks)");
    HANDLE h = CreateThread(nullptr, 0, UpdaterThread, nullptr, 0, nullptr);
    if (h) CloseHandle(h);
}

} // namespace StormInternal

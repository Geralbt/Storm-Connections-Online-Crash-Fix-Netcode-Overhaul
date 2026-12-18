#include "netcode_internal.h"
#include "MinHook.h"

#include <bcrypt.h>
#include <intrin.h>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

// ============================================================================
// [Nekros] Online protection for the additional character "Nekros" (data\patch\171\sound.cpk)
//
// Nekros is a NEW character (characode 11 = "2nek", player setting id 187). A PC without his files cannot load him:
// it would crash or desync. So online he may only be used when EVERYBODY in the Steam lobby has exactly the same files.
//
// - Who has him: each PC with the files writes a small text ("nekros" = first 16 hex digits of the SHA-256 of
//   sound.cpk) into its own Steam lobby member data. The unmodified game never looks at it. Every PC reads the text
//   of the others. Missing / different text = not compatible. Until the answer is there he counts as NOT allowed.
// - Not allowed: the game's own "DLC not owned" state is used for his cell (selection, random, saved teams), see
//   hk_GetPlayerSettingByName. As a second barrier every copy of a team structure replaces him by a normal
//   character (hk_TeamInfoCopy), so he can reach neither the battle nor a packet.
// - Offline nothing changes. Without sound.cpk nothing is installed at all.
// - netcode_config.ini [General] NekrosGuardTest = 1 locks him offline too (to look at the lock without an opponent).
// ============================================================================

namespace StormInternal {

namespace {

constexpr uint32_t kNekrosCharacode = 11;
constexpr uint32_t kNekrosSettingId = 187;
constexpr int32_t  kAnyRealDlcId    = 9; // any id other than -1 makes the game ask its "owned" bit field

// Normal characters of the base game (characode; costume 0) used instead of him.
constexpr uint32_t kSubstitutes[] = { 32, 224, 84, 1 };

constexpr uintptr_t kRva_GetPlayerSettingByName = 0x8683C0;  // int (mgr, const char* code, PlayerSetting* out /*0x40*/)
constexpr uintptr_t kRva_TeamInfoCopy           = 0x00D5870; // TeamInfo* (dst, src); 3 characters, 0x70 bytes each
constexpr uintptr_t kRva_OwnedBits              = 0x2276F55; // bit[player setting id] = 1: usable
constexpr size_t    kSetting_Id                 = 0x00;
constexpr size_t    kSetting_DlcId              = 0x30;

// ccNetEndlessMatchLobbyState_New: functions that fill the team table packets for everybody in the lobby.
constexpr uintptr_t kRva_LobbyTableSendBegin = 0x00F74F0;
constexpr uintptr_t kRva_LobbyTableSendEnd   = 0x00F8F00;

// ccNetSessionData ([net manager + 0xF8] = session + 0x184): lobby SteamID = session + 0x2B8.
constexpr size_t kSessionData_LobbyId = 0x134;

constexpr uint8_t kPrologue_GetPlayerSettingByName[] = { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20,
                                                         0x49, 0x8B, 0xD8, 0x48, 0x8B, 0xF9 };
constexpr uint8_t kPrologue_TeamInfoCopy[] = { 0x4C, 0x8B, 0xCA, 0x4C, 0x8D, 0x41, 0x50, 0x4C, 0x2B, 0xC9, 0x41, 0xBA, 0x03 };

constexpr char      kMemberKey[]      = "nekros";
constexpr ULONGLONG kMatchStartHoldMs = 60000; // sync scene -> first battle frame (loading)
constexpr ULONGLONG kBattleHoldMs     = 3000;  // after the last battle frame
constexpr ULONGLONG kToastAfterMs     = 4000;  // data of a new member needs a moment to arrive

using fnGetPlayerSettingByName_t = int32_t(__fastcall*)(void* mgr, const char* code, uint8_t* out);
using fnTeamInfoCopy_t           = void*(__fastcall*)(uint8_t* dst, const uint8_t* src);

fnGetPlayerSettingByName_t oGetPlayerSettingByName = nullptr;
fnTeamInfoCopy_t           oTeamInfoCopy           = nullptr;

// Flat Steam API (steam_api64.dll of the game).
using fnSteamIface_t        = void*(__cdecl*)();
using fnGetSteamId_t        = uint64_t(__cdecl*)(void*);
using fnNumLobbyMembers_t   = int(__cdecl*)(void*, uint64_t);
using fnLobbyMemberByIdx_t  = uint64_t(__cdecl*)(void*, uint64_t, int);
using fnGetLobbyMemberDat_t = const char*(__cdecl*)(void*, uint64_t, uint64_t, const char*);
using fnSetLobbyMemberDat_t = void(__cdecl*)(void*, uint64_t, const char*, const char*);

struct SteamFns {
    fnSteamIface_t        matchmaking   = nullptr;
    fnSteamIface_t        user          = nullptr;
    fnGetSteamId_t        getSteamId    = nullptr;
    fnNumLobbyMembers_t   numMembers    = nullptr;
    fnLobbyMemberByIdx_t  memberByIndex = nullptr;
    fnGetLobbyMemberDat_t getMemberData = nullptr;
    fnSetLobbyMemberDat_t setMemberData = nullptr;
    bool                  ok            = false;
};
SteamFns s_Steam;

std::wstring s_CpkPath;
std::string  s_MyKey; // written by the guard thread before it is used there

std::atomic<bool>      s_Installed{false};
std::atomic<bool>      s_ForceLocked{false};
std::atomic<uint64_t>  s_AllowedLobby{0};  // everybody in this lobby has the same Nekros
std::atomic<uint64_t>  s_JoinedLobby{0};   // last lobby seen by hk_SessionAddMemberToTable
std::atomic<ULONGLONG> s_MatchStartTick{0};
std::atomic<ULONGLONG> s_BattleTick{0};
std::atomic<bool>      s_MatchLocked{false}; // state when the running match began
std::atomic<uint64_t>  s_MatchLobby{0};      // lobby it is played in
std::atomic<uint32_t>  s_Replaced{0};

bool IsLobbyId(uint64_t id) noexcept {
    return id != 0 && ((id >> 52) & 0xF) == 8; // account type "chat"
}

// false = no network session (offline). *lobby = 0 while the session has no lobby yet.
bool ReadSessionLobby(uint64_t* lobby) noexcept {
    *lobby = 0;
    if (!g_BaseAddress) return false;
    __try {
        const uint8_t* mgr = *reinterpret_cast<const uint8_t* const*>(g_BaseAddress + StormRva::kGlobalNetManagerPtr);
        if (!mgr) return false;
        const uint8_t* data = *reinterpret_cast<const uint8_t* const*>(mgr + 0xF8);
        if (!data) return false;
        uint64_t id = 0;
        std::memcpy(&id, data + kSessionData_LobbyId, sizeof(id));
        *lobby = IsLobbyId(id) ? id : s_JoinedLobby.load(std::memory_order_relaxed);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// The state right now.
bool LockedNow() noexcept {
    if (s_ForceLocked.load(std::memory_order_relaxed)) return true;
    uint64_t lobby = 0;
    if (!ReadSessionLobby(&lobby)) return false;
    return lobby == 0 || s_AllowedLobby.load(std::memory_order_acquire) != lobby;
}

// A running match keeps the state it began with: both PCs loaded the same teams, a player who enters the lobby in the
// meantime must not change them on one side only.
bool MatchRunning() noexcept {
    uint64_t lobby = 0;
    ReadSessionLobby(&lobby);
    if (s_MatchLobby.load(std::memory_order_relaxed) != lobby) return false; // that match belongs to another lobby
    const ULONGLONG now   = GetTickCount64();
    const ULONGLONG start = s_MatchStartTick.load(std::memory_order_relaxed);
    const ULONGLONG tick  = s_BattleTick.load(std::memory_order_relaxed);
    return (start != 0 && now - start < kMatchStartHoldMs) || (tick != 0 && now - tick < kBattleHoldMs);
}

void RememberMatchState() noexcept {
    uint64_t lobby = 0;
    ReadSessionLobby(&lobby);
    s_MatchLocked.store(LockedNow(), std::memory_order_relaxed);
    s_MatchLobby.store(lobby, std::memory_order_relaxed);
}

bool LockedForTeams() noexcept {
    uint64_t lobby = 0;
    if (!s_ForceLocked.load(std::memory_order_relaxed) && !ReadSessionLobby(&lobby)) return false;
    return MatchRunning() ? s_MatchLocked.load(std::memory_order_relaxed) : LockedNow();
}

uint32_t ReadU32(const uint8_t* p) noexcept {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

void WriteU32(uint8_t* p, uint32_t v) noexcept {
    std::memcpy(p, &v, sizeof(v));
}

// 3 characters: u32 characode at first + i*stride, u32 costume right behind it. Returns how many were replaced.
int ReplaceInTeam(uint8_t* first, size_t stride) noexcept {
    int replaced = 0;
    __try {
        for (int i = 0; i < 3; ++i) {
            uint8_t* chr = first + static_cast<size_t>(i) * stride;
            if (ReadU32(chr) != kNekrosCharacode) continue;
            for (const uint32_t candidate : kSubstitutes) {
                bool used = false;
                for (int k = 0; k < 3; ++k) {
                    used = used || ReadU32(first + static_cast<size_t>(k) * stride) == candidate;
                }
                if (used) continue;
                WriteU32(chr, candidate);
                WriteU32(chr + 4, 0);
                ++replaced;
                break;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    return replaced;
}

void LogReplaced(const char* where) noexcept {
    const uint32_t n = s_Replaced.fetch_add(1, std::memory_order_relaxed) + 1;
    if (n <= 20) {
        LogNetcode("[Nekros] #%u replaced by a normal character (%s): not everybody in the lobby has his files.", n, where);
    }
}

void LockSettingCopy(uint8_t* out) noexcept {
    __try {
        if (ReadU32(out + kSetting_Id) != kNekrosSettingId) return;
        WriteU32(out + kSetting_DlcId, static_cast<uint32_t>(kAnyRealDlcId));
        uint8_t* bits = reinterpret_cast<uint8_t*>(g_BaseAddress + kRva_OwnedBits);
        bits[kNekrosSettingId >> 3] = static_cast<uint8_t>(bits[kNekrosSettingId >> 3] & ~(1u << (kNekrosSettingId & 7)));
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

bool IsNekrosSetting(const uint8_t* out) noexcept {
    __try {
        return ReadU32(out + kSetting_Id) == kNekrosSettingId;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// ---------------------------------------------------------------------------- hooks

// Every "may this character be used" test of the character selection reads the setting through this function and then
// checks: DLC id == -1 (always usable) or the owned bit of its id.
int32_t __fastcall hk_GetPlayerSettingByName(void* mgr, const char* code, uint8_t* out) {
    const int32_t rc = oGetPlayerSettingByName(mgr, code, out);
    if (rc != 0 && out && IsNekrosSetting(out) && LockedNow()) LockSettingCopy(out);
    return rc;
}

void* __fastcall hk_TeamInfoCopy(uint8_t* dst, const uint8_t* src) {
    const uintptr_t caller = reinterpret_cast<uintptr_t>(_ReturnAddress()) - g_BaseAddress;
    void* const rc = oTeamInfoCopy(dst, src);
    if (dst && (ReadU32(dst) == kNekrosCharacode || ReadU32(dst + 0x70) == kNekrosCharacode || ReadU32(dst + 0xE0) == kNekrosCharacode)) {
        const bool toLobby = caller >= kRva_LobbyTableSendBegin && caller < kRva_LobbyTableSendEnd;
        if ((toLobby ? LockedNow() : LockedForTeams()) && ReplaceInTeam(dst, 0x70) > 0) {
            LogReplaced(toLobby ? "team table for the lobby" : "team data");
        }
    }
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
    LogNetcode("[Hook] Installed %-43s @ VA 0x%llX (RVA 0x%07llX)", name, static_cast<unsigned long long>(va),
               static_cast<unsigned long long>(rva));
    return true;
}

// ---------------------------------------------------------------------------- lobby thread

// First 16 hex digits of the SHA-256 of the file; empty if it cannot be read.
std::string FileKey(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                           FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    BCRYPT_ALG_HANDLE  alg  = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    bool ok = BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) &&
              BCRYPT_SUCCESS(BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0));
    std::vector<unsigned char> buf(1u << 20);
    while (ok) {
        DWORD got = 0;
        if (!ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &got, nullptr)) {
            ok = false;
            break;
        }
        if (got == 0) break;
        ok = BCRYPT_SUCCESS(BCryptHashData(hash, buf.data(), got, 0));
    }
    UCHAR digest[32] = {};
    if (ok) ok = BCRYPT_SUCCESS(BCryptFinishHash(hash, digest, sizeof(digest), 0));
    if (hash) BCryptDestroyHash(hash);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    CloseHandle(h);
    if (!ok) return {};
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    for (int i = 0; i < 8; ++i) {
        out.push_back(kHex[digest[i] >> 4]);
        out.push_back(kHex[digest[i] & 15]);
    }
    return out;
}

bool ResolveSteam() {
    if (s_Steam.ok) return true;
    const HMODULE m = GetModuleHandleW(L"steam_api64.dll");
    if (!m) return false;
    s_Steam.matchmaking   = reinterpret_cast<fnSteamIface_t>(GetProcAddress(m, "SteamAPI_SteamMatchmaking_v009"));
    s_Steam.user          = reinterpret_cast<fnSteamIface_t>(GetProcAddress(m, "SteamAPI_SteamUser_v023"));
    s_Steam.getSteamId    = reinterpret_cast<fnGetSteamId_t>(GetProcAddress(m, "SteamAPI_ISteamUser_GetSteamID"));
    s_Steam.numMembers    = reinterpret_cast<fnNumLobbyMembers_t>(GetProcAddress(m, "SteamAPI_ISteamMatchmaking_GetNumLobbyMembers"));
    s_Steam.memberByIndex = reinterpret_cast<fnLobbyMemberByIdx_t>(GetProcAddress(m, "SteamAPI_ISteamMatchmaking_GetLobbyMemberByIndex"));
    s_Steam.getMemberData = reinterpret_cast<fnGetLobbyMemberDat_t>(GetProcAddress(m, "SteamAPI_ISteamMatchmaking_GetLobbyMemberData"));
    s_Steam.setMemberData = reinterpret_cast<fnSetLobbyMemberDat_t>(GetProcAddress(m, "SteamAPI_ISteamMatchmaking_SetLobbyMemberData"));
    s_Steam.ok = s_Steam.matchmaking && s_Steam.user && s_Steam.getSteamId && s_Steam.numMembers && s_Steam.memberByIndex &&
                 s_Steam.getMemberData && s_Steam.setMemberData;
    return s_Steam.ok;
}

struct LobbyState {
    int  others     = 0;     // members except this PC
    int  compatible = 0;     // of them: same Nekros files
    bool member     = false; // this PC is in the lobby
};

bool QueryLobby(uint64_t lobby, const char* myKey, bool publish, LobbyState* out) noexcept {
    __try {
        void* mm   = s_Steam.matchmaking();
        void* user = s_Steam.user();
        if (!mm || !user) return false;
        const uint64_t me = s_Steam.getSteamId(user);
        const int n = s_Steam.numMembers(mm, lobby);
        for (int i = 0; i < n && i < 250; ++i) {
            const uint64_t id = s_Steam.memberByIndex(mm, lobby, i);
            if (id == 0) continue;
            if (id == me) {
                out->member = true;
                continue;
            }
            ++out->others;
            const char* v = s_Steam.getMemberData(mm, lobby, id, kMemberKey);
            if (v && std::strcmp(v, myKey) == 0) ++out->compatible;
        }
        if (publish && out->member) s_Steam.setMemberData(mm, lobby, kMemberKey, myKey);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// "Nekros is closed in this lobby: not everybody has his files (or they have another version)." (Russian)
const wchar_t kToastLocked[] =
    L"\u041d\u0435\u043a\u0440\u043e\u0441 \u0432 \u044d\u0442\u043e\u043c \u043b\u043e\u0431\u0431\u0438 \u0437\u0430\u043a\u0440\u044b\u0442:\n"
    L"\u043d\u0435 \u0443 \u0432\u0441\u0435\u0445 \u0438\u0433\u0440\u043e\u043a\u043e\u0432 \u0435\u0441\u0442\u044c \u0435\u0433\u043e \u0444\u0430\u0439\u043b\u044b.";

DWORD WINAPI GuardThread(LPVOID) {
    s_MyKey = FileKey(s_CpkPath);
    if (s_MyKey.empty()) {
        LogNetcode("[Nekros] Cannot read data\\patch\\171\\sound.cpk -> he stays locked online.");
        return 0;
    }
    LogNetcode("[Nekros] Files found, version key %s. Online he is open only if everybody in the lobby has the same key.", s_MyKey.c_str());

    uint64_t  lobby        = 0;
    ULONGLONG lobbySince   = 0;
    ULONGLONG lockedSince  = 0;
    ULONGLONG lastPublish  = 0;
    int       publishes    = 0;
    bool      toastShown   = false;
    int       loggedOthers = -1;
    int       loggedCompat = -1;

    for (;;) {
        Sleep(200);
        uint64_t current = 0;
        ReadSessionLobby(&current);
        const ULONGLONG now = GetTickCount64();
        if (current != lobby) {
            s_AllowedLobby.store(0, std::memory_order_release);
            lobby        = current;
            lobbySince   = now;
            lockedSince  = 0;
            lastPublish  = 0;
            publishes    = 0;
            toastShown   = false;
            loggedOthers = -1;
            loggedCompat = -1;
        }
        if (lobby == 0 || !ResolveSteam()) continue;

        // The text is sent a few times at the start (the first call can come before Steam finished joining).
        const bool publish = publishes < 4 && (lastPublish == 0 || now - lastPublish >= 2000);
        LobbyState st;
        if (!QueryLobby(lobby, s_MyKey.c_str(), publish, &st)) continue;
        if (publish && st.member) {
            ++publishes;
            lastPublish = now;
        }

        const bool allSame = st.member && st.others > 0 && st.compatible == st.others;
        // The game can keep the session object for a while after the lobby was left: nobody is there to protect.
        const bool leftLobby = !st.member && now - lobbySince > 8000;
        s_AllowedLobby.store((allSame || leftLobby) ? lobby : 0, std::memory_order_release);

        if (st.others != loggedOthers || st.compatible != loggedCompat) {
            loggedOthers = st.others;
            loggedCompat = st.compatible;
            LogNetcode("[Nekros] Lobby: %d other player(s), %d with the same Nekros -> %s.", st.others, st.compatible,
                       allSame ? "OPEN" : "LOCKED");
        }
        if (st.member && st.others > 0 && !allSame) {
            if (lockedSince == 0) lockedSince = now;
            if (!toastShown && now - lockedSince >= kToastAfterMs && !MatchRunning()) {
                toastShown = true;
                ShowModToast(kToastLocked, 6000);
            }
        } else {
            lockedSince = 0;
        }
    }
}

} // namespace

// hk_SessionAddMemberToTable: second source of the lobby id.
void NekrosGuardLobbySeen(uint64_t lobby) noexcept {
    if (IsLobbyId(lobby)) s_JoinedLobby.store(lobby, std::memory_order_relaxed);
}

// hk_SyncBase_Initialize: teams are fixed, the battle is about to be loaded.
void NekrosGuardMatchStart() noexcept {
    if (!s_Installed.load(std::memory_order_relaxed)) return;
    if (!MatchRunning()) RememberMatchState();
    s_MatchStartTick.store(GetTickCount64(), std::memory_order_relaxed);
}

// hk_CtrlBattleSync: once per online battle frame.
void NekrosGuardBattleTick() noexcept {
    if (!s_Installed.load(std::memory_order_relaxed)) return;
    if (!MatchRunning()) RememberMatchState();
    s_MatchStartTick.store(0, std::memory_order_relaxed);
    s_BattleTick.store(GetTickCount64(), std::memory_order_relaxed);
}

// hk_NetReliableSendPacket: last barrier for the "selected characters" packet (0xBC bytes, type 8; it can be a relayed one).
void NekrosGuardOutgoing(uint8_t* packet, uint32_t size) noexcept {
    if (!s_Installed.load(std::memory_order_relaxed) || !packet || size != 0xBC || packet[4] != 8) return;
    if (LockedNow() && ReplaceInTeam(packet + 0x10, 0x38) > 0) LogReplaced("selected characters packet");
}

void InstallNekrosGuard(int* pInstalledCount, int* pExpectedCount) noexcept {
    if (!g_BaseAddress) return;
    wchar_t exePath[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    std::wstring dir = exePath;
    const size_t slash = dir.find_last_of(L"\\/");
    dir = (slash != std::wstring::npos) ? dir.substr(0, slash) : L".";
    s_CpkPath = dir + L"\\data\\patch\\171\\sound.cpk";
    if (GetFileAttributesW(s_CpkPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        LogNetcode("[Nekros] Not installed (no data\\patch\\171\\sound.cpk).");
        return;
    }
    s_ForceLocked.store(GetPrivateProfileIntW(L"General", L"NekrosGuardTest", 0, (dir + L"\\netcode_config.ini").c_str()) != 0);

    if (pExpectedCount) *pExpectedCount += 2;
    const bool okSetting = InstallOne("PlayerSetting::GetByName (Nekros lock)", kRva_GetPlayerSettingByName,
                                      kPrologue_GetPlayerSettingByName, sizeof(kPrologue_GetPlayerSettingByName),
                                      reinterpret_cast<LPVOID>(&hk_GetPlayerSettingByName),
                                      reinterpret_cast<LPVOID*>(&oGetPlayerSettingByName));
    const bool okTeam = InstallOne("TeamInfo::operator= (Nekros lock)", kRva_TeamInfoCopy, kPrologue_TeamInfoCopy,
                                   sizeof(kPrologue_TeamInfoCopy), reinterpret_cast<LPVOID>(&hk_TeamInfoCopy),
                                   reinterpret_cast<LPVOID*>(&oTeamInfoCopy));
    if (pInstalledCount) *pInstalledCount += (okSetting ? 1 : 0) + (okTeam ? 1 : 0);
    s_Installed.store(true, std::memory_order_release);
    LogNetcode("[Nekros] Online protection: %s%s", (okSetting && okTeam) ? "ON" : "INCOMPLETE (see errors above)",
               s_ForceLocked.load() ? " | NekrosGuardTest = 1: locked offline too" : "");

    HANDLE h = CreateThread(nullptr, 0, GuardThread, nullptr, 0, nullptr);
    if (h) CloseHandle(h);
}

} // namespace StormInternal

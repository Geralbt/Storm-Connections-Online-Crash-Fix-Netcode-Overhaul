#include "netcode_internal.h"
#include "MinHook.h"
#include <algorithm>
#include <cstring>
#include <cstdio>
#include <cstdarg>
#include <intrin.h>

// ============================================================================
// StormNetcode v2.10 Core Coordinator:
//   - Shared State & Function Pointer Definitions (`namespace StormInternal`)
//   - Module 4:  Battler Micro-Jitter Poll & Paced Dual-Shot FastNACK (`hk_ReceivePackets`)
//   - Module 4b: Spectator Micro-Jitter Poll, Initial-Load Guard & Paced NACK (`hk_ReceiveWatcherPackets`)
//   - Module 5:  BattleBase::CtrlBattleSync Governance & Live Anti-Jitter Shield (`hk_CtrlBattleSync`)
//   - .pdata-Verified MinHook Installation & Shutdown (`InitializeNetcodeHooks`, `ShutdownNetcodeHooks`)
// ============================================================================

NetcodeConfig    g_Config    = {};
NetcodeTelemetry g_Telemetry = {};

namespace StormInternal {

uintptr_t     g_BaseAddress = 0;
LARGE_INTEGER g_QpcFreq     = {};

// Per-match negotiation & per-frame lockstep pacing state
std::atomic<int32_t>  g_NegotiatedTargetDelay{-1};
std::atomic<int32_t>  g_PeerMinDelayFloor{0};
std::atomic<int32_t>  g_CapturedHostRawRttMs{0};
std::atomic<int32_t>  g_ClientTrueRawRttMs{0};
std::atomic<int32_t>  g_LastSentSyntheticRttMs{0};
std::atomic<int32_t>  g_AuthoritativeHostRttMs{0};
std::atomic<bool>     g_HostHandshakeObserved{false};
std::atomic<bool>     g_Battler0HasMod{false};
std::atomic<bool>     g_Battler1HasMod{false};
std::atomic<bool>     g_NegotiationPendingForMatch{false};
std::atomic<uint64_t> g_LastSyncInitTickMs{0};
std::atomic<uint64_t> g_LastNegotiatedPeerSteamId{0};
std::atomic<int32_t>  g_PeerDynamicJitterBoostFrames{0};

// Live Intra-Match Jitter Shield & Gentle Clock-Slip Tracking state
std::atomic<bool>     g_LiveAntiJitterActive{false};
std::atomic<int32_t>  g_LiveAntiJitterRedundancyDepth{3};
std::atomic<int32_t>  g_LiveAntiJitterSpinUs{1100};
std::atomic<int32_t>  g_FramePacerExtraUs{0};
std::atomic<uint64_t> g_LastActiveBattleTickMs{0};
bool                  s_EarlyFightEvaluated     = false;
int32_t               s_LastLiveShieldEvalFrame = 0;

uint64_t s_MatchStartStallCount       = 0;
int32_t  s_MatchPeakSyncFrame         = 0;
uint64_t s_MatchStallsAtPeakFrame     = 0;
uint64_t s_MatchNetStallsAtPeakFrame  = 0;
uint64_t s_MatchSlipStallsAtPeakFrame = 0;
bool     s_OpeningSettleCaptured      = false;
uint64_t s_OpeningSettleStalls        = 0;

uint64_t s_MatchNetworkStalls         = 0;
uint64_t s_MatchClockSlipStalls       = 0;
int32_t  s_LastSteadyStallFrame       = -100;
bool     s_PrevTickWasTentativeSlip   = false;
int32_t  s_ClockSyncWindowTicks       = 0;
int32_t  s_WindowSlipStalls           = 0;
int32_t  s_WindowNetStalls            = 0;
int32_t  s_ClockSyncCleanWindows      = 0;
bool     s_ClockSyncLoggedOnce        = false;

// Sliding 5-second window + calm-down hysteresis for Live Anti-Jitter Shield
struct LiveShieldSample {
    int32_t  frame     = 0;
    uint64_t netStalls = 0;
};
constexpr int32_t kLiveShieldRingCap               = 6; // 6 x 1s buckets = 5s sliding span
LiveShieldSample  s_LiveShieldRing[kLiveShieldRingCap] = {};
int32_t           s_LiveShieldRingCount            = 0;
int32_t           s_LiveShieldRingHead             = 0;
int32_t           s_LiveShieldLastSampleFrame      = 0;
uint64_t          s_LiveShieldPrevBucketNetStalls  = 0;
int32_t           s_LiveShieldCalmSeconds          = 0;
int32_t           s_LiveShieldEngageLogs           = 0;

int32_t s_LastPackedSendFrame          = -1;
int32_t s_SameFrameSendCount           = 0;
int32_t s_LastPackedSpectatorSendFrame = -1;
int32_t s_SameFrameSpectatorSendCount  = 0;
int32_t s_LastStallConfirmedFrame      = -2;
int32_t s_StalledTicksOnConfFrame      = 0;
int32_t s_InitialSpectatorWaitTicks    = 0;
int32_t s_RealModalStallFrames         = 0;
int32_t s_LastLoggedCoercion           = 0;
int32_t s_LastWatcherLoggedCoercion    = 0;

void ResetPerMatchPacingState() noexcept {
    s_LastPackedSendFrame           = -1;
    s_SameFrameSendCount            = 0;
    s_LastPackedSpectatorSendFrame  = -1;
    s_SameFrameSpectatorSendCount   = 0;
    s_LastStallConfirmedFrame       = -2;
    s_StalledTicksOnConfFrame       = 0;
    s_InitialSpectatorWaitTicks     = 0;
    s_RealModalStallFrames          = 0;
    s_LastLoggedCoercion            = 0;
    s_LastWatcherLoggedCoercion     = 0;
    ResetSpectatorRelayState();
    ResetInputFixMatchState();
    s_MatchStartStallCount          = g_Telemetry.lockstepStallFrames.load(std::memory_order_relaxed);
    s_MatchPeakSyncFrame            = 0;
    s_MatchStallsAtPeakFrame        = 0;
    s_MatchNetStallsAtPeakFrame     = 0;
    s_MatchSlipStallsAtPeakFrame    = 0;
    s_OpeningSettleCaptured         = false;
    s_OpeningSettleStalls           = 0;
    s_MatchNetworkStalls            = 0;
    s_MatchClockSlipStalls          = 0;
    s_LastSteadyStallFrame          = -100;
    s_PrevTickWasTentativeSlip      = false;
    s_ClockSyncWindowTicks          = 0;
    s_WindowSlipStalls              = 0;
    s_WindowNetStalls               = 0;
    s_ClockSyncCleanWindows         = 0;
    s_ClockSyncLoggedOnce           = false;
    std::memset(s_LiveShieldRing, 0, sizeof(s_LiveShieldRing));
    s_LiveShieldRingCount           = 0;
    s_LiveShieldRingHead            = 0;
    s_LiveShieldLastSampleFrame     = 0;
    s_LiveShieldPrevBucketNetStalls = 0;
    s_LiveShieldCalmSeconds         = 0;
    s_LiveShieldEngageLogs          = 0;
    g_FramePacerExtraUs.store(0, std::memory_order_relaxed);
    g_LiveAntiJitterActive.store(false);
    g_LiveAntiJitterRedundancyDepth.store(std::clamp(g_Config.redundancy_frame_depth, 1, 5));
    g_LiveAntiJitterSpinUs.store(std::clamp(g_Config.micro_jitter_spin_us, 50, 2000));
    s_EarlyFightEvaluated           = false;
    s_LastLiveShieldEvalFrame       = 0;
}

// Game internal helper function pointers
fnInputBufReset_t            g_fnInputBufReset            = nullptr;
fnInputBufSeedFrames_t       g_fnInputBufSeedFrames       = nullptr;
fnInputBufGetOrAdvanceSlot_t g_fnInputBufGetOrAdvanceSlot = nullptr;
fnFreeSyncExtractFramePkt_t  g_fnFreeSyncExtractFramePkt  = nullptr;
fnFreeSyncSerializeOneFrm_t  g_fnFreeSyncSerializeOneFrm  = nullptr;
fnUdpSocketSend_t            g_fnUdpSocketSend            = nullptr;
fnSyncBaseIsHost_t           g_fnSyncBaseIsHost           = nullptr;
fnLocalInfoGetSlotArray_t    g_fnLocalInfoGetSlotArray    = nullptr;
fnNuccCsOp_t                 g_fnNuccCsLock               = nullptr;
fnNuccCsOp_t                 g_fnNuccCsUnlock             = nullptr;
fnVirtualKeyboardReset_t     g_fnVirtualKeyboardReset     = nullptr;
fnGetKeyboardDevice_t        g_fnGetKeyboardDevice        = nullptr;

// Original trampoline pointers populated by MinHook
fnCtrlBattleSync_t           oCtrlBattleSync           = nullptr;
fnCalcNetFrameByRtt_t        oCalcNetFrameByRtt        = nullptr;
fnSetupFrameSync_t           oSetupFrameSync           = nullptr;
fnUpdateMemberDelay_t        oUpdateMemberDelay        = nullptr;
fnBuildSendPacket_t          oBuildSendPacket          = nullptr;
fnSendSpectatorPacket_t      oSendSpectatorPacket      = nullptr;
fnSendWatcherRelayPacket_t   oSendWatcherRelayPacket   = nullptr;
fnReceivePackets_t           oReceivePackets           = nullptr;
fnReceiveWatcherPackets_t    oReceiveWatcherPackets    = nullptr;
fnSyncBaseInit_t             oSyncBaseInit             = nullptr;
fnSyncBaseRecvHostWorstRtt_t oSyncBaseRecvHostWorstRtt = nullptr;
fnSyncBaseRecvClientRtt_t    oSyncBaseRecvClientRtt    = nullptr;
fnNetReliableSendPacket_t    oNetReliableSendPacket    = nullptr;

fnSteamCopyFriendPersona32_t   oSteamCopyPersonaA          = nullptr;
fnSteamCopyFriendPersona32_t   oSteamCopyPersonaB          = nullptr;
fnSteamGetFriendPersonaWrap_t  oSteamGetPersonaWrapper     = nullptr;
fnKeyboardGetPressedChar_t     oKeyboardGetPressedChar     = nullptr;
fnKeyboardGetPressedKey_t      oKeyboardGetPressedKey      = nullptr;
fnNetIdSearchStateOp_t         oNetIdSearchDtor            = nullptr;
fnNetIdSearchStateOp_t         oNetIdSearchOnVkFinish      = nullptr;
fnNuccD3D11Present_t           oNuccD3D11Present           = nullptr;
fnNuccGetTimeUs_t              oNuccGetTimeUs              = nullptr;
fnNuccGetTimeMs_t              oNuccGetTimeMs              = nullptr;

fnSessionCommSendPkt_t         oSessionCommSendPkt         = nullptr;
fnSessionCommBroadcastPkt_t    oSessionCommBroadcastPkt    = nullptr;
fnSessionCommDestroySockets_t  oSessionCommDestroySockets  = nullptr;
fnSessionOnMemberLeft_t        oSessionOnMemberLeft        = nullptr;
fnSessionGetMySlot_t           oSessionGetMySlot           = nullptr;
fnSessionSortSlots_t           oSessionSortSlots           = nullptr;
fnSessionProcessMsgs_t         oSessionProcessMsgs         = nullptr;
fnSessionAddMember_t           oSessionAddMember           = nullptr;
fnSessionAssignNextUId_t       oSessionAssignNextUId       = nullptr;
fnSessionInvokeCallback_t      oSessionInvokeCallback      = nullptr;
fnSessionCheckNewMember_t      oSessionCheckNewMember      = nullptr;
fnSessionNewMemberTblAdd_t     oSessionNewMemberTblAdd     = nullptr;
fnCustomLobbyUpdateBattleTbl_t oCustomLobbyUpdateBattleTbl = nullptr;
fnCustomLobbyRecvBattleTbl_t   oCustomLobbyRecvBattleTbl   = nullptr;
fnCustomLobbyUiUpdateUsers_t   oCustomLobbyUiUpdateUsers   = nullptr;
fnTeamContainerGetByIndex_t    oTeamContainerGetByIndex    = nullptr;
fnTeamContainerFindByCharId_t  oTeamContainerFindByCharId  = nullptr;
fnTeamContainerFindByIndex_t   oTeamContainerFindByIndex   = nullptr;
fnChatTemplateClearDynamic_t   oChatTemplateClearDynamic   = nullptr;
fnSpSkillGetFloat_t            oSpSkillGetFloatParam1      = nullptr;
fnSpSkillGetFloat_t            oSpSkillGetFloatParam2      = nullptr;
fnSpSkillGetMsgIdPtr_t         oSpSkillGetMsgIdPtr         = nullptr;
fnSpSkillGetDword_t            oSpSkillGetDwordParam       = nullptr;
fnSpSkillGetMessageId_t        oSpSkillGetMessageId        = nullptr;
fnSaveDataSyncShadow_t         oSaveDataSyncShadow         = nullptr;
fnTaskExec_t                   oTaskExec                   = nullptr;
fnTaskMgrAddTask_t             oTaskMgrAddTask             = nullptr;
fnTaskMgrUpdateRange_t         oTaskMgrUpdateRange         = nullptr;
fnTaskMgrUpdateSinglePar_t     oTaskMgrUpdateSinglePar     = nullptr;
fnTaskMgrRemoveTask_t          oTaskMgrRemoveTask          = nullptr;
fnTaskMgrDeleteAllTasks_t      oTaskMgrDeleteAllTasks      = nullptr;
fnNetFesMgrCtor_t              oEvergreenFesCtor           = nullptr;
fnNetFesMgrDtor_t              oEvergreenFesDtor           = nullptr;
fnNetFesMgrCtor_t              oNetFesCtor                 = nullptr;
fnNetFesMgrDtor_t              oNetFesDtor                 = nullptr;
fnTaskCertainExeSDtor_t        oTaskCertainExeSDtor        = nullptr;

// ============================================================================
// 4. Gentle Micro-Jitter Poll & Paced Single-Shot FastNACK Recovery
//    Hook on ccNetFreeBattleSync::ReceivePackets (VA 0x1410F2740)
// ============================================================================

void __fastcall hk_ReceivePackets(ccNetFreeBattleSync* pSync) {
    oReceivePackets(pSync);

    if (!pSync || !pSync->m_pInputBuffer || !pSync->m_bIsStarted || pSync->m_coercionReason != 0) {
        return;
    }

    // Match finished / post-KO victory & rematch screen (verified @ CtrlFighting 0x1410F1BA8):
    // m_bSkipStall (+0x260) != 0 means frame sync is intentionally parked. Suppress both the
    // 1100us MicroJitterPoll spin and vanilla's 9-tick NACK loop (which otherwise sends ~6.7
    // useless NACKs/sec for confirmedFrame+1 until the rematch/lobby transition).
    if (pSync->m_bSkipStall != 0) {
        pSync->m_waitCounter      = 0;
        s_LastStallConfirmedFrame = -2;
        s_StalledTicksOnConfFrame = 0;
        return;
    }

    RepairStartDelayMismatch(pSync);

    ccNetInputBuffer* pBuf = pSync->m_pInputBuffer;

    // Check if TryAdvanceSyncFrame (0x1410ED760) is about to succeed:
    //   When m_currentSyncFrame < 0, it needs m_confirmedAllPlayersFrame >= 0.
    //   When m_currentSyncFrame >= 0, it needs m_confirmedAllPlayersFrame > m_currentSyncFrame.
    auto canAdvanceNow = [&]() -> bool {
        int32_t cur  = pBuf->m_currentSyncFrame;
        int32_t conf = pBuf->m_confirmedAllPlayersFrame;
        return (cur < 0) ? (conf >= 0) : (conf > cur);
    };

    if (canAdvanceNow()) {
        s_LastStallConfirmedFrame = -2;
        s_StalledTicksOnConfFrame = 0;
        return;
    }

    // Gentle Dual-Edge Micro-Jitter Poll:
    // Run on tick 0 (up to 850us, or 1600us when Live Anti-Jitter Shield is active) and tick 1 (up to 450us/550us),
    // spaced by ~40us per poll, catching packets right across 16.67ms VSync boundaries without burning CPU during sustained stalls.
    if (g_Config.enable_micro_jitter_poll &&
        g_Config.micro_jitter_spin_us > 0 &&
        pSync->m_stallFrameCounter <= 1 &&
        g_QpcFreq.QuadPart > 0) {

        int64_t cfgSpinUs = std::clamp<int64_t>(g_Config.micro_jitter_spin_us, 50, 2000);
        if (g_LiveAntiJitterActive.load()) {
            cfgSpinUs = std::max(cfgSpinUs, static_cast<int64_t>(g_LiveAntiJitterSpinUs.load()));
        }

        const int64_t spinUs        = (pSync->m_stallFrameCounter == 0)
            ? cfgSpinUs
            : (g_LiveAntiJitterActive.load() ? 950 : std::min<int64_t>(cfgSpinUs, 650));
        const int64_t pollStepTicks = std::max<int64_t>(1, (g_QpcFreq.QuadPart * 25) / 1000000LL);
        LARGE_INTEGER tStart = {}, tNow = {};
        QueryPerformanceCounter(&tStart);
        const int64_t deadlineTicks = tStart.QuadPart + (g_QpcFreq.QuadPart * spinUs) / 1000000LL;
        int64_t nextPollTicks       = tStart.QuadPart + pollStepTicks;

        while (true) {
            QueryPerformanceCounter(&tNow);
            if (tNow.QuadPart >= deadlineTicks) {
                break;
            }
            if (tNow.QuadPart < nextPollTicks) {
                _mm_pause();
                continue;
            }
            nextPollTicks = tNow.QuadPart + pollStepTicks;
            oReceivePackets(pSync);
            if (canAdvanceNow()) {
                g_Telemetry.jitterPollsRecovered.fetch_add(1, std::memory_order_relaxed);
                s_LastStallConfirmedFrame = -2;
                s_StalledTicksOnConfFrame = 0;
                return;
            }
        }
    }

    // RTT-Aware & 30/60-FPS-Aware Paced FastNACK:
    // In vanilla CtrlFighting (0x1410F1B2C), m_waitCounter fires a NACK every 9 ticks unconditionally,
    // which on high-RTT links (e.g. 230ms) spams duplicate NACKs before the first NACK's reply can
    // physically return, exhausting an unmodded opponent's 16-slot m_resendNodes queue (1 pop/tick).
    // Skip post-KO / match-end idle frames where the engine is no longer stalling (m_bIsStalled == 0).
    if (g_Config.fast_nack_recovery && (pSync->m_bIsStalled != 0 || pBuf->m_currentSyncFrame < 0)) {
        const int32_t conf = pBuf->m_confirmedAllPlayersFrame;
        if (conf != s_LastStallConfirmedFrame) {
            s_LastStallConfirmedFrame = conf;
            s_StalledTicksOnConfFrame = 1;
        } else {
            ++s_StalledTicksOnConfFrame;
        }

        // If ReceivePackets (0x1410F2B2C) already queued a gap-NACK on this tick, don't double-push
        if (pSync->m_missingFramesBegin != pSync->m_missingFramesEnd) {
            pSync->m_waitCounter = 0;
            return;
        }

        const bool    is30Fps   = (GetEngineBattleFps() == 30);
        const int32_t frameMs   = is30Fps ? 33 : 16;
        const int32_t rawRtt    = std::max(0, g_Telemetry.lastRawRttMs.load());
        const int32_t rttTicks  = std::clamp((rawRtt + frameMs - 1) / frameMs, 2, 24);
        const int32_t nackTick1 = 2;
        const int32_t nackTick2 = nackTick1 + std::max(5, rttTicks + 2);
        const int32_t rawStep   = std::max(6, rttTicks + 3);
        const int32_t retryStep = (conf < std::max<int32_t>(1, pSync->m_netDelayFrames))
            ? std::clamp(rttTicks, 4, 10)
            : rawStep;

        const bool shouldFireNack =
            (s_StalledTicksOnConfFrame == nackTick1) ||
            (s_StalledTicksOnConfFrame == nackTick2) ||
            (s_StalledTicksOnConfFrame > nackTick2 && ((s_StalledTicksOnConfFrame - nackTick2) % retryStep) == 0);

        if (shouldFireNack && pSync->m_bDisconnectFlag == 0) {
            pSync->m_waitCounter = 8; // CtrlFighting increments to 9 > 8 -> queues single NACK for (conf + 1)
            if (s_StalledTicksOnConfFrame <= nackTick2) {
                g_Telemetry.fastNacksTriggered.fetch_add(1, std::memory_order_relaxed);
            }
        } else {
            pSync->m_waitCounter = 0; // Suppress premature duplicate NACKs while reply is in flight
        }
    }
}

// ============================================================================
// 4b. Spectator Micro-Jitter Poll, Initial-Load Guard & Paced NACK Recovery
//     Hook on ccNetFreeBattleSync::ReceiveWatcherPackets (VA 0x1410F2D80)
// ============================================================================

void __fastcall hk_ReceiveWatcherPackets(ccNetFreeBattleSync* pSync) {
    oReceiveWatcherPackets(pSync);

    if (!pSync || !pSync->m_pInputBuffer || !pSync->m_bIsStarted) {
        return;
    }

    if (pSync->m_coercionReason != 0) {
        if (s_LastWatcherLoggedCoercion != pSync->m_coercionReason) {
            s_LastWatcherLoggedCoercion = pSync->m_coercionReason;
            LogNetcode("[ReceiveWatcher] Match termination flagged: CoercionReason=%d (Frame=%d)",
                       pSync->m_coercionReason,
                       pSync->m_pInputBuffer ? pSync->m_pInputBuffer->m_currentSyncFrame : -1);
        }
        return;
    }

    // Post-KO / match-end parked state (verified @ CtrlWatching 0x1410F1E48):
    // Prevent bogus post-KO FastNACKs and wasted MicroJitterPoll spin on the victory screen.
    if (pSync->m_bSkipStall != 0) {
        pSync->m_waitCounter        = 0;
        s_LastStallConfirmedFrame   = -2;
        s_StalledTicksOnConfFrame   = 0;
        s_InitialSpectatorWaitTicks = 0;
        return;
    }

    ccNetInputBuffer* pBuf = pSync->m_pInputBuffer;

    auto canAdvanceNow = [&]() -> bool {
        int32_t cur  = pBuf->m_currentSyncFrame;
        int32_t conf = pBuf->m_confirmedAllPlayersFrame;
        return (cur < 0) ? (conf >= 0) : (conf > cur);
    };

    if (canAdvanceNow()) {
        s_LastStallConfirmedFrame   = -2;
        s_StalledTicksOnConfFrame   = 0;
        s_InitialSpectatorWaitTicks = 0;
        return;
    }

    // 1. Initial Pre-First-Packet Wait Guard (m_maxWatcherFrame == 0):
    //    When the Spectator finishes loading into the battle scene slightly before the two Battlers
    //    begin transmitting frame `m_netDelayFrames`, m_maxWatcherFrame (+0x04) is still 0.
    //    Keep m_stallFrameCounter = 0 during this initial handshake window (up to 600 ticks = 10s)
    //    so stage-load skew never eats into the 30-second disconnect timeout, and pace NACK probes
    //    to at most once every 30 ticks (0.5s) so we never overflow the Battlers' 8-slot m_spectatorDeque.
    if (pSync->m_maxWatcherFrame == 0) {
        ++s_InitialSpectatorWaitTicks;
        if (s_InitialSpectatorWaitTicks < 600) {
            pSync->m_stallFrameCounter = 0;
        }
        const bool sendInitialProbe = (s_InitialSpectatorWaitTicks >= 30) &&
                                      ((s_InitialSpectatorWaitTicks % 30) == 0) &&
                                      (pSync->m_bDisconnectFlag == 0);
        pSync->m_waitCounter = sendInitialProbe ? 8 : 0;
        return;
    }

    s_InitialSpectatorWaitTicks = 0;

    // 2. Dual-Edge Micro-Jitter Spin-Poll for Spectators:
    //    Active as soon as the Battlers have transmitted at least one frame (m_maxWatcherFrame > 0),
    //    including at Frame == (m_netDelayFrames - 1) (e.g. Frame=8, the first unseeded frame!).
    if (g_Config.enable_micro_jitter_poll &&
        g_Config.micro_jitter_spin_us > 0 &&
        pSync->m_stallFrameCounter <= 1 &&
        g_QpcFreq.QuadPart > 0) {

        const int64_t cfgSpinUs = std::clamp<int64_t>(g_Config.micro_jitter_spin_us, 50, 2000);
        const int64_t spinUs    = (pSync->m_stallFrameCounter == 0)
            ? cfgSpinUs
            : std::min<int64_t>(cfgSpinUs, 450);
        const int64_t pollStepTicks = std::max<int64_t>(1, (g_QpcFreq.QuadPart * 40) / 1000000LL);
        LARGE_INTEGER tStart = {}, tNow = {};
        QueryPerformanceCounter(&tStart);
        const int64_t deadlineTicks = tStart.QuadPart + (g_QpcFreq.QuadPart * spinUs) / 1000000LL;
        int64_t nextPollTicks       = tStart.QuadPart + pollStepTicks;

        while (true) {
            QueryPerformanceCounter(&tNow);
            if (tNow.QuadPart >= deadlineTicks) {
                break;
            }
            if (tNow.QuadPart < nextPollTicks) {
                _mm_pause();
                continue;
            }
            nextPollTicks = tNow.QuadPart + pollStepTicks;
            oReceiveWatcherPackets(pSync);
            if (canAdvanceNow()) {
                g_Telemetry.jitterPollsRecovered.fetch_add(1, std::memory_order_relaxed);
                s_LastStallConfirmedFrame = -2;
                s_StalledTicksOnConfFrame = 0;
                return;
            }
        }
    }

    // 3. RTT-Aware & 30/60-FPS-Aware Paced Spectator NACK Recovery:
    //    In vanilla CtrlWatcherInputAdvance (0x1410F43F0), CC2 forgot to reset m_waitCounter (+0x44)
    //    after sending a NACK (`cmp eax, 8; jbe`), causing spectators to spam 60 NACKs/sec on every
    //    tick >= 9 and overflow both Battlers' 8-slot m_spectatorDeque!
    //    Space retries by at least (RTT + 2) ticks so a 2nd NACK never fires before the 1st reply can return.
    const int32_t conf = pBuf->m_confirmedAllPlayersFrame;
    if (conf != s_LastStallConfirmedFrame) {
        s_LastStallConfirmedFrame = conf;
        s_StalledTicksOnConfFrame = 1;
    } else {
        ++s_StalledTicksOnConfFrame;
    }

    const bool    is30Fps   = (GetEngineBattleFps() == 30);
    const int32_t frameMs   = is30Fps ? 33 : 16;
    const int32_t rawRtt    = std::max(0, g_Telemetry.lastRawRttMs.load());
    const int32_t rttTicks  = std::clamp((rawRtt + frameMs - 1) / frameMs, 2, 24);
    const int32_t nackTick1 = 4;
    const int32_t nackTick2 = nackTick1 + std::max(6, rttTicks + 2);
    const int32_t retryStep = std::max(8, rttTicks + 4);

    bool shouldSendWatcherNack = false;
    if (g_Config.fast_nack_recovery) {
        shouldSendWatcherNack =
            (s_StalledTicksOnConfFrame == nackTick1) ||
            (s_StalledTicksOnConfFrame == nackTick2) ||
            (s_StalledTicksOnConfFrame > nackTick2 && ((s_StalledTicksOnConfFrame - nackTick2) % retryStep) == 0);
    } else {
        shouldSendWatcherNack = (s_StalledTicksOnConfFrame >= 9 && (s_StalledTicksOnConfFrame % 9) == 0);
    }

    if (shouldSendWatcherNack && pSync->m_bDisconnectFlag == 0) {
        pSync->m_waitCounter = 8; // CtrlWatcherInputAdvance increments to 9 > 8 and sends 1 clean NACK
        if (g_Config.fast_nack_recovery && s_StalledTicksOnConfFrame <= nackTick2) {
            g_Telemetry.fastNacksTriggered.fetch_add(1, std::memory_order_relaxed);
        }
    } else {
        pSync->m_waitCounter = 0; // CtrlWatcherInputAdvance increments to 1 <= 8 (no NACK spam)
    }
}

// ============================================================================
// 5. BattleBase::CtrlBattleSync Governance (VA 0x1408A1F30, RVA 0x8A1F30)
//    Preserves deterministic TaskPause::TRUE / FALSE state transitions while
//    governing the intrusive "Transmitting..." dark UI modal (+0x504).
// ============================================================================

// ============================================================================
// [P2PDiag] TEMPORARY diagnostic (league parallel-fight investigation):
// Once per second during the first 30 s of every match (and while stalled), logs the
// Steam P2P session state between this PC and every other session member, using the
// game's own ISteamNetworking context (same call path as NSUNSC.exe+0x10B137C).
// ============================================================================
namespace {
struct DiagP2PState {           // P2PSessionState_t (Steamworks)
    uint8_t  active;            // m_bConnectionActive
    uint8_t  connecting;        // m_bConnecting
    uint8_t  error;             // m_eP2PSessionError
    uint8_t  relay;             // m_bUsingRelay
    int32_t  bytesQueued;       // m_nBytesQueuedForSend
    int32_t  packetsQueued;     // m_nPacketsQueuedForSend
    uint32_t remoteIp;          // m_nRemoteIP
    uint16_t remotePort;        // m_nRemotePort
    uint16_t pad;
};
using fnSteamCtxInit_t   = void* (*)(void* pCtx);
using fnGetP2PState_t    = bool (__fastcall*)(void* pThis, uint64_t steamId, DiagP2PState* pOut);

void*    s_DiagLastSync        = nullptr;
int32_t  s_DiagLastStarted     = 0;
uint64_t s_DiagMatchTicks      = 0;
uint64_t s_DiagLinesThisMatch  = 0;
int32_t  s_DiagLastCoercion    = 0;
int8_t   s_DiagResolved        = 0;   // 0 = not tried, 1 = ok, -1 = failed
uintptr_t s_DiagCtx            = 0;
uintptr_t s_DiagIatSlot        = 0;

bool DiagResolveSteamNetworking() noexcept {
    if (s_DiagResolved != 0) return s_DiagResolved > 0;
    s_DiagResolved = -1;
    if (!g_BaseAddress) return false;
    __try {
        // Verify game code at +0x10B137C: lea rcx,[rip+ctx] (48 8D 0D) ; call [rip+iat] (FF 15)
        const uint8_t* site = reinterpret_cast<const uint8_t*>(g_BaseAddress + 0x10B137C);
        if (site[0] != 0x48 || site[1] != 0x8D || site[2] != 0x0D || site[7] != 0xFF || site[8] != 0x15) {
            LogNetcode("[P2PDiag] Steam networking call site mismatch, diagnostics disabled.");
            return false;
        }
        const int32_t d1 = *reinterpret_cast<const int32_t*>(site + 3);
        const int32_t d2 = *reinterpret_cast<const int32_t*>(site + 9);
        s_DiagCtx     = reinterpret_cast<uintptr_t>(site) + 7 + d1;
        s_DiagIatSlot = reinterpret_cast<uintptr_t>(site) + 13 + d2;
        s_DiagResolved = 1;
        LogNetcode("[P2PDiag] enabled (ctx=+0x%llX, iat=+0x%llX).",
                   static_cast<unsigned long long>(s_DiagCtx - g_BaseAddress),
                   static_cast<unsigned long long>(s_DiagIatSlot - g_BaseAddress));
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool DiagGetP2PState(uint64_t steamId, DiagP2PState* out) noexcept {
    __try {
        auto fnCtx = *reinterpret_cast<fnSteamCtxInit_t*>(s_DiagIatSlot);
        if (!fnCtx) return false;
        void** ppIface = reinterpret_cast<void**>(fnCtx(reinterpret_cast<void*>(s_DiagCtx)));
        if (!ppIface || !*ppIface) return false;
        void* iface = *ppIface;
        auto vtbl = *reinterpret_cast<void***>(iface);
        auto fn = reinterpret_cast<fnGetP2PState_t>(vtbl[6]);   // ISteamNetworking::GetP2PSessionState
        std::memset(out, 0, sizeof(*out));
        return fn(iface, steamId, out);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

void P2PDiagTick(ccNetFreeBattleSync* pSync) noexcept {
    if (!pSync) return;
    __try {
        if (pSync != s_DiagLastSync || (pSync->m_bIsStarted && !s_DiagLastStarted)) {
            s_DiagLastSync = pSync;
            s_DiagMatchTicks = 0;
            s_DiagLinesThisMatch = 0;
            s_DiagLastCoercion = 0;
        }
        s_DiagLastStarted = pSync->m_bIsStarted;
        if (!pSync->m_bIsStarted) return;
        ++s_DiagMatchTicks;

        const bool coercionNow = (pSync->m_coercionReason != 0 && pSync->m_coercionReason != s_DiagLastCoercion);
        if (coercionNow) s_DiagLastCoercion = pSync->m_coercionReason;
        const bool windowTick = (s_DiagMatchTicks <= 1800 && (s_DiagMatchTicks % 60 == 1));
        const bool stallTick  = (pSync->m_stallFrameCounter > 30 && (s_DiagMatchTicks % 60 == 1));
        if (!(windowTick || stallTick || coercionNow)) return;
        if (s_DiagLinesThisMatch >= 150) return;
        if (!DiagResolveSteamNetworking()) return;
        ++s_DiagLinesThisMatch;

        const auto* pSession = reinterpret_cast<const uint8_t*>(pSync->m_pNetSession);
        const int32_t myIdx  = pSync->m_myPlayerIdx;
        const int32_t mySlot = (myIdx >= 0 && myIdx < 4) ? myIdx : (pSync->m_battlerCount + pSync->m_myWatcherIdx);
        const int32_t myMember = (mySlot >= 0 && mySlot < 8) ? pSync->m_memberIds[mySlot] : -1;

        char line[900];   // LogNetcode formats into a 960-byte buffer
        int  n = _snprintf_s(line, sizeof(line), _TRUNCATE,
                             "[P2PDiag] t=%llu f=%d myIdx=%d me=m%d battlers=[m%d,m%d] stall=%d coercion=%d |",
                             static_cast<unsigned long long>(s_DiagMatchTicks),
                             pSync->m_pInputBuffer ? pSync->m_pInputBuffer->m_currentSyncFrame : -1,
                             myIdx, myMember,
                             static_cast<int>(pSync->m_memberIds[0]), static_cast<int>(pSync->m_memberIds[1]),
                             pSync->m_stallFrameCounter, pSync->m_coercionReason);
        if (pSession && n > 0) {
            // Same bound the game uses when it walks the session slot table (NSUNSC.exe+0x10F332B: [session+0x2C]).
            int32_t slotCount = *reinterpret_cast<const int32_t*>(pSession + 0x2C);
            if (slotCount < 0 || slotCount > 8) slotCount = 8;
            for (int32_t i = 0; i < slotCount && n > 0 && n < static_cast<int>(sizeof(line)) - 96; ++i) {
                const uint8_t* entry = pSession + 0x13C + static_cast<size_t>(i) * 0x48;
                const uint64_t sid  = *reinterpret_cast<const uint64_t*>(entry + 0x38);
                const int32_t  mid  = *reinterpret_cast<const int32_t*>(entry + 0x40);
                if (!IsValidSteamId(sid) || mid == myMember) continue;
                DiagP2PState st{};
                const bool ok = DiagGetP2PState(sid, &st);
                const int  w = _snprintf_s(line + n, sizeof(line) - n, _TRUNCATE,
                                           " m%d(..%04X):%s act=%u conn=%u err=%u relay=%u q=%dB/%dp |",
                                           mid, static_cast<unsigned>(sid & 0xFFFF), ok ? "" : "noSession",
                                           static_cast<unsigned>(st.active), static_cast<unsigned>(st.connecting),
                                           static_cast<unsigned>(st.error), static_cast<unsigned>(st.relay),
                                           st.bytesQueued, st.packetsQueued);
                if (w <= 0) break;
                n += w;
            }
        }
        LogNetcode("%s", line);

        // Stuck at the very beginning: show which of the first frames have arrived from each battler. The first real
        // frame of a peer is its own input delay, so different delays on the two PCs are visible here. Read only.
        const ccNetInputBuffer* buf = pSync->m_pInputBuffer;
        if (stallTick && buf && buf->m_currentSyncFrame < 24) {
            char got[2][25];
            for (int32_t p = 0; p < 2; ++p) {
                for (int32_t f = 0; f < 24; ++f) got[p][f] = '.';
                got[p][24] = '\0';
            }
            for (int32_t i = 0; i < 64; ++i) {
                const ccNetFrameSlot& slot = buf->m_slots[i];
                if (slot.frameNumber < 0 || slot.frameNumber >= 24) continue;
                for (int32_t p = 0; p < 2; ++p) {
                    // '#' = really sampled / received, '-' = only pre-seeded by this PC (its own delay)
                    if (slot.players[p].bReceived != 0) got[p][slot.frameNumber] = slot.players[p].optionByte ? '#' : '-';
                }
            }
            LogNetcode("[StartDiag] Stuck at frame %d: my delay=%d f, confirmed=%d, send counter=%d | frames 0..23 received: m%d [%s] m%d [%s]",
                       buf->m_currentSyncFrame, pSync->m_netDelayFrames, buf->m_confirmedAllPlayersFrame, pSync->m_sendFrameCounter,
                       static_cast<int>(pSync->m_memberIds[0]), got[0], static_cast<int>(pSync->m_memberIds[1]), got[1]);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}
} // namespace

// ============================================================================
// [GameTrace] TEMPORARY diagnostics (league round-transition investigation):
//   - NSUNSC.exe+0x127BF80 is the game's compiled-out debug printf (spills rdx/r8/r9 and returns;
//     6530 call sites, no data references). Hooking it forwards the game's OWN internal trace
//     (scene / battle / league / network messages) into storm_netcode.log while an online session
//     exists, rate-limited per format string. The original is a no-op, so it is never called.
//   - ccSceneFreeBattleNextRound::CtrlState (+0x6B4220, between-round state machine, state at +0x150,
//     wait counter at +0x140): logs every state transition and reports states that do not advance
//     (state 3 waits for support characters with NO timeout in vanilla).
//   - UI method invoker (+0x72C350, rdx = movie key, r9 = method): logs round/result HUD calls such as
//     SetNextStateRoundStart, so HUD round flow can be compared with the battle state machine.
// ============================================================================
namespace {

constexpr uintptr_t kRva_GameDebugPrintf    = 0x127BF80;
constexpr uintptr_t kRva_NextRoundCtrlState = 0x06B4220;
constexpr uintptr_t kRva_UiInvokeMethod     = 0x072C350;

constexpr uint8_t kPrologue_GameDebugPrintf[]    = { 0x48, 0x89, 0x54, 0x24, 0x10, 0x4C, 0x89, 0x44, 0x24, 0x18, 0x4C, 0x89, 0x4C, 0x24, 0x20, 0xC3 };
constexpr uint8_t kPrologue_NextRoundCtrlState[] = { 0x40, 0x56, 0x48, 0x83, 0xEC, 0x40, 0x48, 0x63, 0x81, 0x50, 0x01, 0x00, 0x00, 0x48, 0x8B, 0xF1 };
constexpr uint8_t kPrologue_UiInvokeMethod[]     = { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x57 };

using fnGameDebugPrintf_t = void (*)(const char* fmt, ...);
using fnNextRoundCtrl_t   = void (__fastcall*)(void* pScene);
using fnUiInvoke_t        = void* (__fastcall*)(void* pThis, const char* key, void* arg, const char* method);

fnGameDebugPrintf_t oGameDebugPrintf = nullptr;
fnNextRoundCtrl_t   oNextRoundCtrl   = nullptr;
fnUiInvoke_t        oUiInvoke        = nullptr;

uintptr_t s_RdataBegin = 0;
uintptr_t s_RdataEnd   = 0;

constexpr size_t   kGameTraceSlots      = 4096;   // power of two
constexpr uint32_t kGameTraceBurst      = 6;      // first N hits of each message are logged
constexpr uint32_t kGameTraceEvery      = 500;    // afterwards 1 of every N hits (with count)
constexpr uint32_t kGameTraceMaxLines   = 12000;  // per game session
constexpr uint32_t kGameTracePerSecond  = 120;    // protects the 256-line log ring from bursts

constexpr uint32_t kGameTraceBurstKey   = 60;     // burst for round/battle-begin messages

struct GameTraceSlot {
    std::atomic<uintptr_t> key{0};
    std::atomic<uint32_t>  hits{0};
    std::atomic<uint8_t>   verdict{0};   // 0 = unclassified, 1 = normal, 2 = muted (per-frame spam), 3 = key message
};
GameTraceSlot          s_GameTraceSlots[kGameTraceSlots];
std::atomic<uint32_t>  s_GameTraceLines{0};
std::atomic<uint64_t>  s_GameTraceSecond{0};
std::atomic<uint32_t>  s_GameTraceInSecond{0};

void ResolveGameTraceRdataRange() noexcept {
    if (!g_BaseAddress) return;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(g_BaseAddress);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(g_BaseAddress + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (std::memcmp(sec[i].Name, ".rdata", 6) == 0) {
            s_RdataBegin = g_BaseAddress + sec[i].VirtualAddress;
            s_RdataEnd   = s_RdataBegin + sec[i].Misc.VirtualSize;
            return;
        }
    }
}

bool GameTraceOnline() noexcept {
    if (!g_BaseAddress) return false;
    const uint8_t* pNetMgr = *reinterpret_cast<const uint8_t* const*>(g_BaseAddress + StormRva::kGlobalNetManagerPtr);
    return pNetMgr && *reinterpret_cast<const void* const*>(pNetMgr + 0xF8) != nullptr;
}

GameTraceSlot* GameTraceSlotFor(uintptr_t key) noexcept {
    const size_t h = static_cast<size_t>(((key >> 2) * 0x9E3779B97F4A7C15ULL) >> 52);
    for (size_t i = 0; i < 32; ++i) {
        GameTraceSlot& s = s_GameTraceSlots[(h + i) & (kGameTraceSlots - 1)];
        uintptr_t cur = s.key.load(std::memory_order_acquire);
        if (cur == 0) {
            uintptr_t expected = 0;
            cur = s.key.compare_exchange_strong(expected, key, std::memory_order_acq_rel) ? key : expected;
        }
        if (cur == key) {
            return &s;
        }
    }
    return nullptr; // table saturated
}

// Returns the 1-based hit count of this key (format string / method name pointer).
uint32_t GameTraceHit(uintptr_t key) noexcept {
    GameTraceSlot* s = GameTraceSlotFor(key);
    return s ? s->hits.fetch_add(1, std::memory_order_relaxed) + 1 : 0xFFFFFFFFu; // saturated: treat as very frequent
}

bool GameTraceAdmit(uint32_t hit, uint32_t burst = kGameTraceBurst) noexcept {
    if (hit > burst && (hit % kGameTraceEvery) != 0) return false;
    const uint64_t sec = GetTickCount64() / 1000ULL;
    uint64_t prev = s_GameTraceSecond.load(std::memory_order_relaxed);
    if (prev != sec && s_GameTraceSecond.compare_exchange_strong(prev, sec, std::memory_order_relaxed)) {
        s_GameTraceInSecond.store(0, std::memory_order_relaxed);
    }
    if (s_GameTraceInSecond.fetch_add(1, std::memory_order_relaxed) >= kGameTracePerSecond) return false;
    return s_GameTraceLines.fetch_add(1, std::memory_order_relaxed) < kGameTraceMaxLines;
}

size_t TraceAppend(char* out, size_t pos, size_t cap, const char* s) noexcept {
    while (*s && pos + 1 < cap) out[pos++] = *s++;
    out[pos] = '\0';
    return pos;
}

// Copies at most maxChars printable characters of a (possibly wide) C string. May fault: callers run under SEH.
void TraceCopyString(char* dst, size_t cap, const void* src, bool wide, int maxChars) {
    if (cap == 0) return;
    size_t n = 0;
    if (!src) {
        TraceAppend(dst, 0, cap, "(null)");
        return;
    }
    if (reinterpret_cast<uintptr_t>(src) < 0x10000) {
        TraceAppend(dst, 0, cap, "(bad)");
        return;
    }
    if (maxChars < 0 || maxChars > 160) maxChars = 160;
    for (int i = 0; i < maxChars && n + 1 < cap; ++i) {
        unsigned int ch = wide ? static_cast<unsigned int>(static_cast<const wchar_t*>(src)[i])
                               : static_cast<unsigned int>(static_cast<const unsigned char*>(src)[i]);
        if (ch == 0) break;
        if (wide && ch > 0x7F) ch = '?';
        dst[n++] = (ch < 0x20) ? ' ' : static_cast<char>(ch);
    }
    dst[n] = '\0';
}

// Minimal printf subset formatter: never writes through %n, never hands an unvalidated format to the CRT.
void FormatGameTraceUnsafe(char* out, size_t cap, const char* fmt, va_list ap) {
    size_t pos = 0;
    out[0] = '\0';
    const char* p = fmt;
    for (int guard = 0; *p && pos + 1 < cap && guard < 256; ++guard) {
        if (*p != '%') {
            out[pos++] = *p++;
            out[pos]   = '\0';
            continue;
        }
        ++p;
        if (*p == '%') {
            out[pos++] = '%';
            out[pos]   = '\0';
            ++p;
            continue;
        }
        char flags[8] = {};
        int  nf = 0;
        while (*p && (*p == '-' || *p == '+' || *p == ' ' || *p == '#' || *p == '0') && nf < 6) flags[nf++] = *p++;
        int width = -1;
        if (*p == '*') { width = va_arg(ap, int); ++p; }
        else if (*p >= '0' && *p <= '9') { width = 0; while (*p >= '0' && *p <= '9') width = width * 10 + (*p++ - '0'); }
        int prec = -1;
        if (*p == '.') {
            ++p;
            if (*p == '*') { prec = va_arg(ap, int); ++p; }
            else { prec = 0; while (*p >= '0' && *p <= '9') prec = prec * 10 + (*p++ - '0'); }
        }
        width = std::clamp(width, -1, 48);
        prec  = std::clamp(prec, -1, 48);
        bool wide64 = false, longFlag = false;
        if (p[0] == 'h') { ++p; if (*p == 'h') ++p; }
        else if (p[0] == 'l' && p[1] == 'l') { wide64 = true; p += 2; }
        else if (p[0] == 'l') { longFlag = true; ++p; }
        else if (p[0] == 'I' && p[1] == '6' && p[2] == '4') { wide64 = true; p += 3; }
        else if (p[0] == 'I' && p[1] == '3' && p[2] == '2') { p += 3; }
        else if (p[0] == 'I' || p[0] == 'z' || p[0] == 'j' || p[0] == 't') { wide64 = true; ++p; }
        else if (p[0] == 'L') { ++p; }
        const char conv = *p;
        if (!conv) break;
        ++p;

        char spec[32];
        int  sp = 0;
        spec[sp++] = '%';
        for (int i = 0; i < nf; ++i) spec[sp++] = flags[i];
        if (width >= 0) sp += std::snprintf(spec + sp, sizeof(spec) - sp, "%d", width);
        if (prec >= 0)  sp += std::snprintf(spec + sp, sizeof(spec) - sp, ".%d", prec);

        char tmp[200];
        tmp[0] = '\0';
        switch (conv) {
            case 'd': case 'i': {
                const long long v = wide64 ? va_arg(ap, long long) : static_cast<long long>(va_arg(ap, int));
                spec[sp++] = 'l'; spec[sp++] = 'l'; spec[sp++] = 'd'; spec[sp] = '\0';
                std::snprintf(tmp, sizeof(tmp), spec, v);
                break;
            }
            case 'u': case 'x': case 'X': case 'o': {
                const unsigned long long v = wide64 ? va_arg(ap, unsigned long long)
                                                    : static_cast<unsigned long long>(va_arg(ap, unsigned int));
                spec[sp++] = 'l'; spec[sp++] = 'l'; spec[sp++] = conv; spec[sp] = '\0';
                std::snprintf(tmp, sizeof(tmp), spec, v);
                break;
            }
            case 'c': case 'C': {
                const int c = va_arg(ap, int);
                tmp[0] = (c >= 0x20 && c < 0x7F) ? static_cast<char>(c) : '?';
                tmp[1] = '\0';
                break;
            }
            case 's': case 'S': {
                const void* sptr = va_arg(ap, const void*);
                char sv[164];
                TraceCopyString(sv, sizeof(sv), sptr, conv == 'S' || longFlag, prec);
                spec[sp++] = 's'; spec[sp] = '\0';
                std::snprintf(tmp, sizeof(tmp), (width >= 0) ? spec : "%s", sv);
                break;
            }
            case 'p': {
                const void* v = va_arg(ap, const void*);
                std::snprintf(tmp, sizeof(tmp), "%p", v);
                break;
            }
            case 'f': case 'F': case 'e': case 'E': case 'g': case 'G': case 'a': case 'A': {
                const double v = va_arg(ap, double);
                spec[sp++] = conv; spec[sp] = '\0';
                std::snprintf(tmp, sizeof(tmp), spec, v);
                break;
            }
            case 'n': {
                (void)va_arg(ap, void*); // consume, never write
                break;
            }
            default: {
                // Unknown conversion: emit the rest verbatim (argument alignment can no longer be trusted).
                pos = TraceAppend(out, pos, cap, "%");
                pos = TraceAppend(out, pos, cap, p - 1);
                return;
            }
        }
        pos = TraceAppend(out, pos, cap, tmp);
    }
}

bool TryFormatGameTrace(char* out, size_t cap, const char* fmt, va_list ap) noexcept {
    __try {
        FormatGameTraceUnsafe(out, cap, fmt, ap);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        if (cap) out[0] = '\0';
        return false;
    }
}

bool TryCopyCString(char* dst, size_t cap, const char* src) noexcept {
    __try {
        TraceCopyString(dst, cap, src, false, static_cast<int>(cap) - 1);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        if (cap) dst[0] = '\0';
        return false;
    }
}

void SanitizeTraceLine(char* s) noexcept {
    size_t len = std::strlen(s);
    for (size_t i = 0; i < len; ++i) {
        if (s[i] == '\r' || s[i] == '\n' || s[i] == '\t') s[i] = ' ';
    }
    while (len > 0 && s[len - 1] == ' ') s[--len] = '\0';
}

// 2 = per-frame spam that pushed useful lines out of the log, 3 = round / battle-begin messages
// (the burst of 6 hid the round-2 begin lines in the previous build), 4 = the desync fingerprint line
// (always parsed for [DesyncDiag], printed like a key line), 1 = everything else.
uint8_t ClassifyTraceFormat(const char* fmt) noexcept {
    char f[168];
    if (!TryCopyCString(f, sizeof(f), fmt) || f[0] == '\0') return 1;
    if (std::strstr(f, "checkHandler")) return 4;
    static const char* const kMuted[] = { "CheckSum", "Check Sum", "UDP Reveice", "Remain Size", "frame deviate",
                                          "IsMemberConnected", "LimitPosition", "SkillPosition", "skillHandle", "TEX:",
                                          "OpenerLoad", "DuelLoader", "AccessoryLoader", "parsing sim:", "Successfully apply" };
    for (const char* k : kMuted) {
        if (std::strstr(f, k)) return 2;
    }
    static const char* const kKey[] = { "Begin", "Round", "ROUND", "Winner", "Judge", "TimeUp", "TimeOver", "Draw",
                                        "Result", "Coercion", "BattleState", "DEAD", "Dead", "Initialize", "BattleGroup",
                                        "StartFrameSync", "SetBattleGroup" };
    for (const char* k : kKey) {
        if (std::strstr(f, k)) return 3;
    }
    return 1;
}

void hk_GameDebugPrintf(const char* fmt, ...) {
    const uintptr_t f = reinterpret_cast<uintptr_t>(fmt);
    if (f < s_RdataBegin || f >= s_RdataEnd || !GameTraceOnline()) return;
    GameTraceSlot* const slot = GameTraceSlotFor(f);
    const uint32_t hit = slot ? slot->hits.fetch_add(1, std::memory_order_relaxed) + 1 : 0xFFFFFFFFu;
    uint8_t verdict = slot ? slot->verdict.load(std::memory_order_acquire) : 1;
    if (verdict == 0) {
        verdict = ClassifyTraceFormat(fmt);
        slot->verdict.store(verdict, std::memory_order_release);
    }
    if (verdict == 2) return;
    const bool admit = GameTraceAdmit(hit, (verdict >= 3) ? kGameTraceBurstKey : kGameTraceBurst);
    if (!admit && verdict != 4) return;

    char buf[640];
    va_list ap;
    va_start(ap, fmt);
    const bool ok = TryFormatGameTrace(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (!ok) {
        if (admit) LogNetcode("[Game] <unreadable argument> fmt=+0x%llX", static_cast<unsigned long long>(f - g_BaseAddress));
        return;
    }
    SanitizeTraceLine(buf);
    if (buf[0] == '\0') return;
    if (verdict == 4) {
        NoteDesyncCheckLine(buf);
        if (!admit) return;
    }
    if (hit > kGameTraceBurst) {
        LogNetcode("[Game] %s  (x%u)", buf, hit);
    } else {
        LogNetcode("[Game] %s", buf);
    }
}

// ============================================================================
// [RoundFix] Between-round "round loser stays down" rescue  +  [RoundDiag] diagnostics.
//
// Vanilla flow: ccSceneFreeBattleNextRound::CtrlState (+0x6B4220), on state 4 -> 5, calls +0x63FA30 which
// gives the round loser PL_ACT_BETWEEN_ROUND_LOSER (0xD2). That action (+0x63F4B0) starts the get-up through
// the PL_ACT_DMG_DOWN2NUT handler, which plays animation 8 WITHOUT checking that it actually started
// (+0x9DA0EC; the sibling DOWN_AGAIN handler does check and falls back to neutral). The 0xD2 update step
// only reacts to animation 8 (wait, then play 0x4A) and animation 0x4A (mark ready, return to neutral).
// With any other animation it does nothing, forever: the loser keeps lying through the next round and the
// round can only end by time-up. Both league logs of the 9 Dec session show exactly that, identically on
// both PCs (no desync: the between-round scene ran the same tick counts on both machines).
//
// Fix. Every decision reads simulation state only and runs inside simulation tasks, so all peers that run
// this DLL take the same decision on the same frame (lockstep-safe). Active only in online sessions.
//  1) PL_ACT_BETWEEN_ROUND_LOSER update: if the get-up animation is neither 8 nor 0x4A for 20 frames
//     (or animation 8 never ends within 240 frames), finish the action exactly like vanilla's 0x4A branch
//     (ready flag, return to neutral, opponent ready). If return-to-neutral is refused, force PL_ACT_NUT.
//  2) NextRound state 6 -> 7 and scene end: a team leader that is still in a lying / dead action gets
//     BETWEEN_ROUND_LOSER (so 1) can finish its get-up); at scene end a leader stuck in 0xD2 without any
//     get-up animation is finished directly.
// Diagnostics: leader action snapshots at every NextRound transition and every second for 30 s after it,
// the last leader action changes before the scene, and every leader action change (with caller RVA)
// from the scene start until 30 s into the next round.
// ============================================================================
constexpr uintptr_t kRva_BattleGlobalPtr      = 0x21D74C8; // battle object: +0x2B8 round result, +0x131D28 wins, +0x131D30 wins needed
constexpr uintptr_t kRva_GetTeamLeader        = 0x0AD8880; // ccPlayer* (int team): member 0 of team 0/1
constexpr uintptr_t kRva_MarkRoundReady       = 0x09CCC10; // void (ccPlayer*): [+0xE90] = 1 unless [+0xF34]
constexpr uintptr_t kRva_BetweenRoundLoserAct = 0x063F4B0; // CtrlAct PL_ACT_BETWEEN_ROUND_LOSER (ccPlayer*, phase 0/1/2)
constexpr uintptr_t kRva_ChangeActionCore     = 0x09E7C50; // int (ccPlayer*, action, force, flag): queues [+0xEAC]

constexpr uint8_t kPrologue_BetweenRoundLoserAct[] = { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x30, 0x8B, 0xFA, 0x48, 0x8B, 0xD9 };
constexpr uint8_t kPrologue_ChangeActionCore[]     = { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x48 };

// ccPlayer fields / vtable slots (NSUNSC.exe v1.71)
constexpr size_t kChr_Team        = 0xE60;
constexpr size_t kChr_ActE64      = 0xE64;
constexpr size_t kChr_RoundReady  = 0xE90;
constexpr size_t kChr_ActCur      = 0xEA4;
constexpr size_t kChr_ActPrev     = 0xEA8;
constexpr size_t kChr_ActNext     = 0xEAC;
constexpr size_t kChr_ActPending  = 0xEC0;
constexpr size_t kChr_ReadyBlock  = 0xF34;
constexpr size_t kChr_AnimCtrl    = 0x208;
constexpr size_t kAnimCtrl_Id     = 0x2C;
constexpr size_t kVt_GetOpponent     = 0xDC0;
constexpr size_t kVt_SetAction       = 0xDE0;
constexpr size_t kVt_ReturnToNeutral = 0xDE8;
constexpr size_t kVt_ChangeAction    = 0xE18;

constexpr int32_t kAct_Neutral           = 0x01;
constexpr int32_t kAct_BetweenRoundLoser = 0xD2;
constexpr int32_t kAnim_GetUp            = 0x08;
constexpr int32_t kAnim_Neutral          = 0x4A;

constexpr uint32_t kBrlStuckOtherFrames = 20;   // get-up animation never started
constexpr uint32_t kBrlStuckGetUpFrames = 240;  // get-up animation never ends (normal get-up is far shorter)
constexpr uint32_t kBrlMaxForcedFinish  = 3;

using fnGetTeamLeader_t    = void* (__fastcall*)(int32_t team);
using fnChrVoid_t          = void (__fastcall*)(void* ch);
using fnChrGetChr_t        = void* (__fastcall*)(void* ch);
using fnChrSetAction_t     = int32_t (__fastcall*)(void* ch, int32_t action);
using fnCtrlAct_t          = void (__fastcall*)(void* ch, int32_t phase);
using fnChangeActionCore_t = int32_t (__fastcall*)(void* ch, int32_t action, int32_t force, int32_t flag);

fnCtrlAct_t          oBetweenRoundLoserAct = nullptr;
fnChangeActionCore_t oChangeActionCore     = nullptr;

struct ChrSnap {
    int32_t team;
    int32_t cur;
    int32_t prev;
    int32_t next;
    int32_t pend;
    int32_t e64;
    int32_t anim;
    int32_t ready;
    int32_t block;
};

bool ReadI32Safe(const void* base, size_t off, int32_t* out) noexcept {
    if (reinterpret_cast<uintptr_t>(base) < 0x10000) return false;
    __try {
        *out = *reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(base) + off);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool ReadChrSnap(const void* ch, ChrSnap* s) noexcept {
    if (reinterpret_cast<uintptr_t>(ch) < 0x10000) return false;
    __try {
        const auto* b = static_cast<const uint8_t*>(ch);
        s->team  = *reinterpret_cast<const int32_t*>(b + kChr_Team);
        s->cur   = *reinterpret_cast<const int32_t*>(b + kChr_ActCur);
        s->prev  = *reinterpret_cast<const int32_t*>(b + kChr_ActPrev);
        s->next  = *reinterpret_cast<const int32_t*>(b + kChr_ActNext);
        s->pend  = *reinterpret_cast<const int32_t*>(b + kChr_ActPending);
        s->e64   = *reinterpret_cast<const int32_t*>(b + kChr_ActE64);
        s->ready = *reinterpret_cast<const int32_t*>(b + kChr_RoundReady);
        s->block = *reinterpret_cast<const int32_t*>(b + kChr_ReadyBlock);
        const uint8_t* anim = *reinterpret_cast<const uint8_t* const*>(b + kChr_AnimCtrl);
        s->anim = anim ? *reinterpret_cast<const int32_t*>(anim + kAnimCtrl_Id) : kAnim_Neutral; // same fallback as +0x9A2860
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

void* LeaderOf(int32_t team) noexcept {
    if (!g_BaseAddress || team < 0 || team > 1) return nullptr;
    __try {
        return reinterpret_cast<fnGetTeamLeader_t>(g_BaseAddress + kRva_GetTeamLeader)(team);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return nullptr;
    }
}

int32_t LeaderTeamOf(const void* ch) noexcept {
    if (!ch) return -1;
    if (ch == LeaderOf(0)) return 0;
    if (ch == LeaderOf(1)) return 1;
    return -1;
}

int32_t CurrentSimFrame() noexcept {
    if (!g_BaseAddress) return -1;
    __try {
        const auto* pSync = *reinterpret_cast<const ccNetFreeBattleSync* const*>(g_BaseAddress + StormRva::kGlobalNetFreeBattleSyncPtr);
        if (!pSync || !pSync->m_bIsStarted || !pSync->m_pInputBuffer) return -1;
        return pSync->m_pInputBuffer->m_currentSyncFrame;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
}

struct BattleRoundSnap {
    int32_t result;
    int32_t flags;
    int32_t wins0;
    int32_t wins1;
    int32_t need;
};

bool ReadBattleRoundSnap(BattleRoundSnap* s) noexcept {
    if (!g_BaseAddress) return false;
    __try {
        const uint8_t* bt = *reinterpret_cast<const uint8_t* const*>(g_BaseAddress + kRva_BattleGlobalPtr);
        if (!bt) return false;
        s->result = *reinterpret_cast<const int32_t*>(bt + 0x2B8);
        s->flags  = *reinterpret_cast<const int32_t*>(bt + 0x2C0);
        s->wins0  = *reinterpret_cast<const int32_t*>(bt + 0x131D28);
        s->wins1  = *reinterpret_cast<const int32_t*>(bt + 0x131D2C);
        s->need   = *reinterpret_cast<const int32_t*>(bt + 0x131D30);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

const char* ActName(int32_t a) noexcept {
    switch (a) {
        case 0x00: return "NONE";
        case 0x01: return "NUT";
        case 0x02: return "RUN";
        case 0x03: return "RUN_STOP";
        case 0x04: return "JMP_V";
        case 0x05: return "JMP_F";
        case 0x06: return "FALL";
        case 0x08: return "LAND";
        case 0x18: return "DMG_NORMAL";
        case 0x19: return "DMG_SMASH_UP";
        case 0x1A: return "DMG_SMASH_DOWN";
        case 0x1B: return "DMG_SMASH_DOWN_BOUND";
        case 0x1C: return "DMG_SMASH_SIDE";
        case 0x1D: return "DMG_TO_DOWN";
        case 0x1E: return "DMG_TO_DOWN_SLOW";
        case 0x1F: return "DMG_DOWN_TO_DOWN";
        case 0x20: return "DMG_DOWN_LP";
        case 0x21: return "DMG_DOWN2NUT";
        case 0x22: return "DMG_DOWN_AGAIN";
        case 0x23: return "DMG_AIR_TO_FALL";
        case 0x24: return "DMG_AIR_TO_DOWN";
        case 0x25: return "DMG_RISE";
        case 0x28: return "DMG_FALL_BACK";
        case 0x29: return "DMG_FALL_BACK_INVINCIBLE";
        case 0x2A: return "DMG_FALL_FRONT";
        case 0x2B: return "DMG_CRASH_GROUND";
        case 0x2C: return "DMG_CRASH_WALL";
        case 0x2D: return "DMG_RESTRAINT";
        case 0x48: return "THROW_BEGIN";
        case 0x4F: return "DIRECTION_ATK";
        case 0x50: return "DIRECTION_DMG";
        case 0x5C: return "WIN";
        case 0x5D: return "LOSE";
        case 0x60: return "DO_NOTHING";
        case 0x67: return "BTL_BEFORE_LEADER";
        case 0x68: return "BTL_BEFORE_LEADER_DASH";
        case 0x69: return "DEAD_DUEL";
        case 0x6A: return "DEAD_DUEL_SMASH";
        case 0x6B: return "DEAD_DUEL_DOWN";
        case 0x6C: return "DEAD_DUEL_AIR";
        case 0x73: return "DODGE_WARP_GROUP";
        case 0xD1: return "BETWEEN_ROUND_WINNER";
        case 0xD2: return "BETWEEN_ROUND_LOSER";
        case 0xD3: return "SUP_SLEEP";
        case 0xE7: return "BTL_BEFORE_SUPPORT";
        case 0xE8: return "PARTNER_DOWN";
        default:   return "?";
    }
}

// Actions in which a leader lies on the ground (or is dead). None of them is legitimate once the
// between-round scene has refilled HP and is about to start the next round.
bool IsLyingAction(int32_t a) noexcept {
    switch (a) {
        case 0x1A: case 0x1B: case 0x1D: case 0x1E: case 0x1F: case 0x20: case 0x22: case 0x24:
        case 0x28: case 0x29: case 0x2A: case 0x2B: case 0x2C: case 0x50: case 0x5D:
        case 0x69: case 0x6A: case 0x6B: case 0x6C:
            return true;
        default:
            return false;
    }
}

std::atomic<uint32_t> s_RoundDiagLines{0};
constexpr uint32_t    kRoundDiagMaxLines = 3000;
std::atomic<int32_t>  s_RoundWatchPhase{0};        // 0 idle, 1 between-round scene running, 2 next round started
std::atomic<uint32_t> s_PostWatchCalls{0};         // CtrlBattleSync ticks since the next round started
std::atomic<uint32_t> s_SceneWatchCalls{0};        // CtrlBattleSync ticks since the between-round scene started
uint32_t              s_PostWatchLastLogged = 0;   // CtrlBattleSync thread only
constexpr uint32_t    kPostWatchTicks       = 1800; // ~30 s
constexpr uint32_t    kPostWatchEvery       = 60;   // ~1 s

bool RoundDiagAdmit() noexcept {
    return s_RoundDiagLines.fetch_add(1, std::memory_order_relaxed) < kRoundDiagMaxLines;
}

void FormatLeader(char* out, size_t cap, int32_t team) noexcept {
    ChrSnap s{};
    void* ch = LeaderOf(team);
    if (!ch || !ReadChrSnap(ch, &s)) {
        std::snprintf(out, cap, "L%d[none]", team);
        return;
    }
    std::snprintf(out, cap, "L%d[%s(0x%X) next=0x%X pend=%d prev=0x%X e64=0x%X anim=0x%X rdy=%d blk=%d]",
                  team, ActName(s.cur), s.cur, s.next, s.pend, s.prev, s.e64, s.anim, s.ready, s.block);
}

void LogLeaders(const char* tag) noexcept {
    if (!RoundDiagAdmit()) return;
    char a[200];
    char b[200];
    FormatLeader(a, sizeof(a), 0);
    FormatLeader(b, sizeof(b), 1);
    LogNetcode("[RoundDiag] f=%d %s: %s %s", CurrentSimFrame(), tag, a, b);
}

// --- leader action change history (ChangeAction core hook) ---
struct LeaderActEvt {
    int32_t  frame;
    int32_t  team;
    int32_t  req;
    int32_t  cur;
    int32_t  force;
    int32_t  rc;
    uint32_t callerRva;
};
constexpr uint32_t kActRingSize = 64;
LeaderActEvt s_ActRing[kActRingSize] = {};
uint32_t     s_ActRingCount          = 0;
LeaderActEvt s_ActLastLogged[2]      = {};
uint32_t     s_ActRepeat[2]          = {};
SRWLOCK      s_ActRingLock           = SRWLOCK_INIT;

void LogLeaderActEvt(const LeaderActEvt& e, const char* suffix) noexcept {
    LogNetcode("[RoundDiag] f=%d L%d action %s(0x%X) -> %s(0x%X) force=%d rc=%d caller=+0x%X%s",
               e.frame, e.team, ActName(e.cur), e.cur, ActName(e.req), e.req, e.force, e.rc, e.callerRva, suffix);
}

void RecordLeaderAction(void* ch, int32_t req, int32_t curBefore, int32_t force, int32_t rc, uintptr_t caller) noexcept {
    const int32_t team = LeaderTeamOf(ch);
    if (team < 0) return;
    LeaderActEvt e{};
    e.frame     = CurrentSimFrame();
    e.team      = team;
    e.req       = req;
    e.cur       = curBefore;
    e.force     = force;
    e.rc        = rc;
    e.callerRva = static_cast<uint32_t>((caller >= g_BaseAddress) ? caller - g_BaseAddress : 0);
    const bool live = s_RoundWatchPhase.load(std::memory_order_acquire) != 0;
    bool     logIt   = false;
    uint32_t repeats = 0;
    AcquireSRWLockExclusive(&s_ActRingLock);
    s_ActRing[s_ActRingCount % kActRingSize] = e;
    ++s_ActRingCount;
    if (live) {
        LeaderActEvt& last = s_ActLastLogged[team];
        if (last.req == e.req && last.cur == e.cur && last.callerRva == e.callerRva && last.rc == e.rc) {
            repeats = ++s_ActRepeat[team];          // same request every frame: log 1 of 60
            logIt   = (repeats % 60u) == 0u;
        } else {
            last              = e;
            s_ActRepeat[team] = 0;
            logIt             = true;
        }
    }
    ReleaseSRWLockExclusive(&s_ActRingLock);
    if (logIt && RoundDiagAdmit()) {
        LogLeaderActEvt(e, repeats ? "  (repeated every frame)" : "");
    }
}

void DumpLeaderActionHistory() noexcept {
    LeaderActEvt copy[kActRingSize];
    AcquireSRWLockExclusive(&s_ActRingLock);
    const uint32_t count = s_ActRingCount;
    std::memcpy(copy, s_ActRing, sizeof(copy));
    s_ActRingCount = 0;
    std::memset(s_ActLastLogged, 0, sizeof(s_ActLastLogged));
    std::memset(s_ActRepeat, 0, sizeof(s_ActRepeat));
    ReleaseSRWLockExclusive(&s_ActRingLock);
    const uint32_t n = (count < kActRingSize) ? count : kActRingSize;
    if (!RoundDiagAdmit()) return;
    LogNetcode("[RoundDiag] Last %u leader action changes before the between-round scene:", n);
    for (uint32_t i = count - n; i < count; ++i) {
        if (!RoundDiagAdmit()) break;
        LogLeaderActEvt(copy[i % kActRingSize], "  (history)");
    }
}

int32_t __fastcall hk_ChangeActionCore(void* ch, int32_t action, int32_t force, int32_t flag) {
    const uintptr_t caller = reinterpret_cast<uintptr_t>(_ReturnAddress());
    int32_t curBefore = -1;
    ReadI32Safe(ch, kChr_ActCur, &curBefore);
    const int32_t rc = oChangeActionCore(ch, action, force, flag);
    if (GameTraceOnline()) {
        RecordLeaderAction(ch, action, curBefore, force, rc, caller);
    }
    if (GrabOverlayWants(action, curBefore)) {
        GrabOverlayOnChangeAction(ch, LeaderTeamOf(ch), action, curBefore, force, rc);
    }
    return rc;
}

// ============================================================================
// [FpsFix] One slow frame must not switch the whole lobby to 30 FPS
//
// ccNetCommunicateUserInfo's per-frame task (+0x624C70) stores 1 / (duration of the LAST frame) in [this+0x3C].
// SendMyFPSSetting (+0x624300) and the Endless/League lobby (ccNetEndlessMatchLobbyState_New::CtrlState_InAnm,
// +0x102DD0) turn that single sample into the "this PC can run 60 FPS" flag: fps / 30 < 1.4 (below 42 FPS) -> 0.
// ccSceneBattleModeRootBase::Initialize then runs EVERY battle of the session at 30 FPS if ANY member sent 0.
// So one hitch (alt-tab, overlay, stream encoder, VPN, loading) at the wrong moment on any of the 8 PCs turns the
// next battles into 30 FPS for everybody ("after the 3rd restart of the parallel battle it became 30 frames").
// Fix: after the game's update, replace [this+0x3C] with the MEDIAN FPS of the last 32 presented frames
// (system_tuning.cpp). A PC that really runs below 42 FPS still reports 30; a single spike no longer does.
// ============================================================================
constexpr uintptr_t kRva_UserInfoUpdate          = 0x0624C70;
constexpr uint8_t   kPrologue_UserInfoUpdate[]   = { 0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x6C, 0x24, 0x18, 0x48, 0x89, 0x74, 0x24, 0x20, 0x57 };
constexpr size_t    kUserInfo_InstantFps         = 0x3C;
constexpr float     kGameFps60Threshold          = 42.0f; // fps / 30 >= 1.4

using fnUserInfoUpdate_t = uintptr_t(__fastcall*)(void* self, void* a2, void* a3, void* a4);
fnUserInfoUpdate_t oUserInfoUpdate = nullptr;
std::atomic<uint32_t> s_FpsFixSaves{0};

uintptr_t __fastcall hk_UserInfoUpdate(void* self, void* a2, void* a3, void* a4) {
    const uintptr_t rc = oUserInfoUpdate(self, a2, a3, a4);
    float smooth = 0.0f;
    if (self && GetSmoothedPresentFps(&smooth)) {
        float* pFps = reinterpret_cast<float*>(static_cast<uint8_t*>(self) + kUserInfo_InstantFps);
        const float instant = *pFps; // written by the game a moment ago
        *pFps = smooth;
        if (instant < kGameFps60Threshold && smooth >= kGameFps60Threshold) {
            const uint32_t n = s_FpsFixSaves.fetch_add(1) + 1;
            if (n <= 10 || (n % 200) == 0) {
                LogNetcode("[FpsFix] #%u slow frame: game measured %.1f FPS (would report '30 FPS PC' -> lobby battles at 30 FPS); reporting the median %.1f FPS instead.",
                           n, static_cast<double>(instant), static_cast<double>(smooth));
            }
        }
    }
    return rc;
}

// --- forced transitions (all calls are the game's own functions, as vanilla calls them) ---
bool ForceFinishBetweenRoundLoserSeh(void* ch) noexcept {
    __try {
        const uintptr_t* vt = *reinterpret_cast<const uintptr_t* const*>(ch);
        const auto markReady = reinterpret_cast<fnChrVoid_t>(g_BaseAddress + kRva_MarkRoundReady);
        markReady(ch);
        reinterpret_cast<fnChrVoid_t>(vt[kVt_ReturnToNeutral / sizeof(uintptr_t)])(ch);
        void* opp = reinterpret_cast<fnChrGetChr_t>(vt[kVt_GetOpponent / sizeof(uintptr_t)])(ch);
        if (opp) markReady(opp);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool ForceActionSeh(void* ch, int32_t action, bool viaSetAction, int32_t* rcOut) noexcept {
    *rcOut = 0;
    __try {
        const uintptr_t* vt = *reinterpret_cast<const uintptr_t* const*>(ch);
        if (viaSetAction) {
            *rcOut = reinterpret_cast<fnChrSetAction_t>(vt[kVt_SetAction / sizeof(uintptr_t)])(ch, action);
        } else {
            *rcOut = reinterpret_cast<fnChangeActionCore_t>(vt[kVt_ChangeAction / sizeof(uintptr_t)])(ch, action, 1, 0);
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool HasQueuedActionOtherThan(const ChrSnap& s, int32_t action) noexcept {
    return s.pend != 0 && s.next != action;
}

void FinishStuckLoser(void* ch, const ChrSnap& s, const char* why, uint32_t frames) noexcept {
    LogNetcode("[RoundFix] f=%d L%d stuck in BETWEEN_ROUND_LOSER (%s, anim=0x%X for %u f) -> finishing it like vanilla (ready + return to neutral).",
               CurrentSimFrame(), s.team, why, s.anim, frames);
    const bool ok = ForceFinishBetweenRoundLoserSeh(ch);
    ChrSnap a{};
    if (ReadChrSnap(ch, &a) && a.cur == kAct_BetweenRoundLoser && !HasQueuedActionOtherThan(a, kAct_BetweenRoundLoser)) {
        int32_t rc = 0;
        ForceActionSeh(ch, kAct_Neutral, false, &rc);
        LogNetcode("[RoundFix] L%d return-to-neutral %s -> forced PL_ACT_NUT via ChangeAction (rc=%d).",
                   s.team, ok ? "was refused" : "faulted", rc);
    }
}

struct BrlTrack {
    void*    ch;
    uint32_t framesGetUp;
    uint32_t framesOther;
    uint32_t forced;
};
BrlTrack s_Brl[8]     = {};
uint32_t s_BrlNext    = 0;
SRWLOCK  s_BrlLock    = SRWLOCK_INIT;

BrlTrack* BrlFindLocked(void* ch, bool create) noexcept {
    for (BrlTrack& t : s_Brl) {
        if (t.ch == ch) return &t;
    }
    if (!create) return nullptr;
    for (BrlTrack& t : s_Brl) {
        if (t.ch == nullptr) {
            t = BrlTrack{ ch, 0, 0, 0 };
            return &t;
        }
    }
    BrlTrack& t = s_Brl[s_BrlNext++ % 8u];
    t = BrlTrack{ ch, 0, 0, 0 };
    return &t;
}

void __fastcall hk_BetweenRoundLoserAct(void* ch, int32_t phase) {
    oBetweenRoundLoserAct(ch, phase);
    if (!GameTraceOnline()) return;
    ChrSnap s{};
    if (!ReadChrSnap(ch, &s)) return;

    if (phase == 0 || phase == 2) {
        AcquireSRWLockExclusive(&s_BrlLock);
        if (BrlTrack* t = BrlFindLocked(ch, phase == 0)) {
            *t = (phase == 0) ? BrlTrack{ ch, 0, 0, 0 } : BrlTrack{};
        }
        ReleaseSRWLockExclusive(&s_BrlLock);
        if (RoundDiagAdmit()) {
            LogNetcode("[RoundDiag] f=%d L%d BETWEEN_ROUND_LOSER %s: anim=0x%X cur=0x%X next=0x%X pend=%d rdy=%d",
                       CurrentSimFrame(), s.team, (phase == 0) ? "enter (get-up should start: anim 8)" : "exit",
                       s.anim, s.cur, s.next, s.pend, s.ready);
        }
        return;
    }
    if (phase != 1 || s.cur != kAct_BetweenRoundLoser || HasQueuedActionOtherThan(s, kAct_BetweenRoundLoser)) return;

    bool        stuck  = false;
    bool        gaveUp = false;
    uint32_t    frames = 0;
    AcquireSRWLockExclusive(&s_BrlLock);
    if (BrlTrack* t = BrlFindLocked(ch, true)) {
        if (s.anim == kAnim_Neutral) {
            t->framesGetUp = 0;
            t->framesOther = 0;                       // vanilla completes the action itself
        } else if (s.anim == kAnim_GetUp) {
            frames = ++t->framesGetUp;
            stuck  = frames >= kBrlStuckGetUpFrames;
        } else {
            frames = ++t->framesOther;
            stuck  = frames >= kBrlStuckOtherFrames;
        }
        if (stuck) {
            if (t->forced >= kBrlMaxForcedFinish) {
                gaveUp = (t->forced == kBrlMaxForcedFinish);
                if (gaveUp) ++t->forced;               // log the give-up once
                stuck = false;
            } else {
                ++t->forced;
                t->framesGetUp = 0;
                t->framesOther = 0;
            }
        }
    }
    ReleaseSRWLockExclusive(&s_BrlLock);

    if (stuck) {
        FinishStuckLoser(ch, s, (s.anim == kAnim_GetUp) ? "get-up animation never ends" : "get-up animation never started", frames);
    } else if (gaveUp) {
        LogNetcode("[RoundFix] L%d still stuck in BETWEEN_ROUND_LOSER after %u forced finishes (anim=0x%X) -> giving up, see [RoundDiag] lines.",
                   s.team, kBrlMaxForcedFinish, s.anim);
    }
}

// NextRound state 6 -> 7 / scene end: leaders must be standing (or getting up) by now.
void RescueLeaders(const char* when, bool sceneEnd) noexcept {
    for (int32_t team = 0; team < 2; ++team) {
        void* ch = LeaderOf(team);
        ChrSnap s{};
        if (!ch || !ReadChrSnap(ch, &s)) continue;
        const bool queuedGetUp = (s.pend != 0 && s.next == kAct_BetweenRoundLoser && s.cur != kAct_BetweenRoundLoser);
        if (IsLyingAction(s.cur) && !queuedGetUp) {
            int32_t rc = 0;
            const bool ok = ForceActionSeh(ch, kAct_BetweenRoundLoser, true, &rc);
            const int32_t rcSet = rc;
            if (!ok || rc == 0) {
                ForceActionSeh(ch, kAct_BetweenRoundLoser, false, &rc);
            }
            LogNetcode("[RoundFix] f=%d %s: L%d leader still lying in %s(0x%X) anim=0x%X -> BETWEEN_ROUND_LOSER get-up (SetAction rc=%d, final rc=%d).",
                       CurrentSimFrame(), when, team, ActName(s.cur), s.cur, s.anim, rcSet, rc);
        } else if (sceneEnd && s.cur == kAct_BetweenRoundLoser && !HasQueuedActionOtherThan(s, kAct_BetweenRoundLoser) &&
                   s.anim != kAnim_GetUp && s.anim != kAnim_Neutral) {
            FinishStuckLoser(ch, s, "still down at the end of the between-round scene", 0);
        }
    }
}

void StartPostRoundWatch() noexcept {
    s_PostWatchCalls.store(0, std::memory_order_relaxed);
    s_RoundWatchPhase.store(2, std::memory_order_release);
}

// Called from hk_CtrlBattleSync every frame (read-only).
void RoundDiagTick() noexcept {
    const int32_t phase = s_RoundWatchPhase.load(std::memory_order_acquire);
    if (phase == 1) {
        // Scene never reached state 7 (disconnect, quit): stop the live action log after ~60 s.
        if (s_SceneWatchCalls.fetch_add(1, std::memory_order_relaxed) > 3600u) {
            int32_t expected = 1;
            s_RoundWatchPhase.compare_exchange_strong(expected, 0, std::memory_order_acq_rel);
        }
        return;
    }
    if (phase != 2) return;
    const uint32_t tick = s_PostWatchCalls.fetch_add(1, std::memory_order_relaxed);
    if (tick == 0) s_PostWatchLastLogged = 0;
    if (tick > kPostWatchTicks) {
        int32_t expected = 2;
        if (s_RoundWatchPhase.compare_exchange_strong(expected, 0, std::memory_order_acq_rel)) {
            LogLeaders("post-round watch finished (~30 s)");
        }
        return;
    }
    if (tick == 0 || tick - s_PostWatchLastLogged >= kPostWatchEvery) {
        s_PostWatchLastLogged = tick;
        char tag[64];
        std::snprintf(tag, sizeof(tag), "+%u ticks into next round", tick);
        LogLeaders(tag);
    }
}

struct NextRoundSnap {
    int32_t state;
    int32_t wait;
    int32_t f158;
    int32_t f15c;
    int32_t f160;
    int32_t f194;
};

bool ReadNextRoundSnap(const void* pScene, NextRoundSnap* out) noexcept {
    __try {
        const auto* b = static_cast<const uint8_t*>(pScene);
        out->state = *reinterpret_cast<const int32_t*>(b + 0x150);
        out->wait  = *reinterpret_cast<const int32_t*>(b + 0x140);
        out->f158  = *reinterpret_cast<const int32_t*>(b + 0x158);
        out->f15c  = *reinterpret_cast<const int32_t*>(b + 0x15C);
        out->f160  = *reinterpret_cast<const int32_t*>(b + 0x160);
        out->f194  = *reinterpret_cast<const int32_t*>(b + 0x194);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

const void* s_NrScene        = nullptr;
int32_t     s_NrState        = -99;
uint64_t    s_NrTicksInState = 0;
uint64_t    s_NrSceneTicks   = 0;
uint32_t    s_NrLines        = 0;

void __fastcall hk_NextRoundCtrlState(void* pScene) {
    NextRoundSnap before{};
    const bool okBefore = pScene && ReadNextRoundSnap(pScene, &before);
    oNextRoundCtrl(pScene);
    NextRoundSnap after{};
    if (!okBefore || !ReadNextRoundSnap(pScene, &after)) return;
    const bool online = GameTraceOnline();
    const bool logOk  = s_NrLines <= 3000;

    // New scene: other object, or the (reused) state machine went backwards (it only moves forward 0..7).
    if (pScene != s_NrScene || before.state < s_NrState) {
        s_NrScene        = pScene;
        s_NrState        = before.state;
        s_NrTicksInState = 0;
        s_NrSceneTicks   = 0;
        s_SceneWatchCalls.store(0, std::memory_order_relaxed);
        s_RoundWatchPhase.store(1, std::memory_order_release);
        if (logOk) {
            ++s_NrLines;
            BattleRoundSnap b{ -1, -1, -1, -1, -1 };
            ReadBattleRoundSnap(&b);
            LogNetcode("[NextRound] Between-round scene started (state=%d, online=%d) | round result=%d flags=0x%X wins=%d:%d need=%d",
                       before.state, online ? 1 : 0, b.result, b.flags, b.wins0, b.wins1, b.need);
            DumpLeaderActionHistory();
            LogLeaders("scene start");
        }
    }
    ++s_NrSceneTicks;
    if (after.state != s_NrState) {
        const int32_t from = s_NrState;
        if (logOk) {
            ++s_NrLines;
            LogNetcode("[NextRound] state %d -> %d after %llu ticks (scene tick %llu, wait=%d, f158=%d f15c=%d f160=%d)",
                       from, after.state,
                       static_cast<unsigned long long>(s_NrTicksInState + 1),
                       static_cast<unsigned long long>(s_NrSceneTicks),
                       after.wait, after.f158, after.f15c, after.f160);
            char tag[48];
            std::snprintf(tag, sizeof(tag), "after state %d -> %d", from, after.state);
            LogLeaders(tag);
        }
        s_NrState        = after.state;
        s_NrTicksInState = 0;
        if (from == 6 && after.state == 7) {
            if (online) RescueLeaders("NextRound state 6->7", false);
            StartPostRoundWatch();
        }
    } else if ((++s_NrTicksInState % 300ULL) == 0ULL && logOk) {
        ++s_NrLines;
        LogNetcode("[NextRound] still in state %d for %llu ticks (wait=%d, f158=%d f15c=%d f160=%d)",
                   after.state, static_cast<unsigned long long>(s_NrTicksInState),
                   after.wait, after.f158, after.f15c, after.f160);
        LogLeaders("stalled state");
    }
    // State 7 sets +0x194 once the round-start UI finished and the scene is about to close.
    if (before.f194 == 0 && after.f194 != 0) {
        if (logOk) {
            ++s_NrLines;
            LogNetcode("[NextRound] scene finished after %llu ticks (next round starts).", static_cast<unsigned long long>(s_NrSceneTicks));
            LogLeaders("scene end");
        }
        if (online) RescueLeaders("NextRound scene end", true);
        if (s_RoundWatchPhase.load(std::memory_order_acquire) != 2) StartPostRoundWatch();
    }
}

bool UiMethodOfInterest(const char* m) noexcept {
    static const char* const kKeys[] = { "Round", "Result", "Win", "Lose", "Draw", "TimeUp", "TimeOver",
                                         "TimeCounter", "PostBattle", "BattleEnd", "Judge", "Finish", "KO" };
    for (const char* k : kKeys) {
        if (std::strstr(m, k)) return true;
    }
    return false;
}

void* __fastcall hk_UiInvoke(void* pThis, const char* key, void* arg, const char* method) {
    if (method && GameTraceOnline()) {
        char m[72];
        if (TryCopyCString(m, sizeof(m), method) && m[0] && UiMethodOfInterest(m)) {
            const uint32_t hit = GameTraceHit(reinterpret_cast<uintptr_t>(method) ^ 0x1);
            if (GameTraceAdmit(hit)) {
                char k[72];
                TryCopyCString(k, sizeof(k), key);
                LogNetcode("[UI] %s.%s%s", k, m, (hit > kGameTraceBurst) ? "  (repeated)" : "");
            }
        }
    }
    return oUiInvoke(pThis, key, arg, method);
}

// ============================================================================
// [RoundsFix] Rounds-to-win must be valid and IDENTICAL on every PC of a fight.
// battle+0x131D30 ("wins needed") is copied at battle setup from settings+0xA98. Ranked / casual / event lobbies
// write 2 there and the league / tournament lobby states copy their room value, but the custom lobby
// (ccNetEndlessMatchLobbyState_New), which is also what runs the league rule, never writes it: every PC keeps the
// value of the last mode it played. 9 Dec logs: host Geralbt need=2, client EarlGrey need=-1. Consequences:
//   - need <= 0: +0x63FA30 (signed compare) never gives the round loser BETWEEN_ROUND_LOSER and the match-over
//     check +0x951930 (unsigned compare) never fires -> loser lies forever / match never ends;
//   - different values on the battlers: the on-KO handler +0x66AFF0 takes a different branch on each PC
//     -> "IsDeviate" coercion -> both players dropped at the first KO (host-group disconnect of 9 Dec 03:22).
// Fix: in the custom lobby set the setting to 2 (best of 3: the game's start-up default and the ranked value),
// and before every CtrlBattleSync tick of an online battle normalise the battle value the same way, so it is
// already identical on every PC before the first KO can read it.
// ============================================================================
constexpr uintptr_t kRva_GameSettingsPtr  = 0x21C9460; // settings object: +0xA98 rounds-to-win for the next battle
constexpr size_t    kSettings_RoundsToWin = 0xA98;
constexpr size_t    kBattle_RoundsToWin   = 0x131D30;
constexpr int32_t   kOnlineRoundsToWin    = 2;

std::atomic<bool> s_CustomLobbySeen{false};
const void*       s_RoundsLastBattle    = nullptr;   // CtrlBattleSync thread only (log once per battle object/value)
int32_t           s_RoundsLastLoggedOld = INT32_MIN;

bool ReadGlobalObjI32Seh(uintptr_t ptrRva, size_t off, uint8_t** objOut, int32_t* valOut) noexcept {
    *objOut = nullptr;
    __try {
        uint8_t* obj = *reinterpret_cast<uint8_t* const*>(g_BaseAddress + ptrRva);
        if (!obj) return false;
        *valOut = *reinterpret_cast<const int32_t*>(obj + off);
        *objOut = obj;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool WriteObjI32Seh(uint8_t* obj, size_t off, int32_t value) noexcept {
    __try {
        *reinterpret_cast<int32_t*>(obj + off) = value;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Before every CtrlBattleSync tick of an online battle (pSync present).
void EnforceBattleRoundsToWin() noexcept {
    if (!g_BaseAddress) return;
    uint8_t* battle = nullptr;
    int32_t  need   = 0;
    if (!ReadGlobalObjI32Seh(kRva_BattleGlobalPtr, kBattle_RoundsToWin, &battle, &need)) return;
    const bool invalid  = (need <= 0);
    const bool mismatch = s_CustomLobbySeen.load(std::memory_order_acquire) && need != kOnlineRoundsToWin;
    if (!invalid && !mismatch) return;
    if (!WriteObjI32Seh(battle, kBattle_RoundsToWin, kOnlineRoundsToWin)) return;
    if (battle != s_RoundsLastBattle || need != s_RoundsLastLoggedOld) {
        s_RoundsLastBattle    = battle;
        s_RoundsLastLoggedOld = need;
        LogNetcode("[RoundsFix] Battle rounds-to-win was %d on this PC (%s) -> %d, identical on every PC of the fight.",
                   need, invalid ? "invalid: loser would stay down and the match would never end"
                                 : "left over from another mode: would desync against the other battler",
                   kOnlineRoundsToWin);
    }
    uint8_t* settings = nullptr;
    int32_t  rounds   = 0;
    if (ReadGlobalObjI32Seh(kRva_GameSettingsPtr, kSettings_RoundsToWin, &settings, &rounds) && rounds != kOnlineRoundsToWin) {
        WriteObjI32Seh(settings, kSettings_RoundsToWin, kOnlineRoundsToWin);
    }
}

} // namespace

void NormalizeLobbyRoundsSetting() noexcept {
    if (!g_BaseAddress) return;
    s_CustomLobbySeen.store(true, std::memory_order_release);
    uint8_t* settings = nullptr;
    int32_t  rounds   = 0;
    if (!ReadGlobalObjI32Seh(kRva_GameSettingsPtr, kSettings_RoundsToWin, &settings, &rounds) || rounds == kOnlineRoundsToWin) return;
    if (WriteObjI32Seh(settings, kSettings_RoundsToWin, kOnlineRoundsToWin)) {
        LogNetcode("[RoundsFix] Custom/league lobby: rounds-to-win setting was %d on this PC (this lobby never sets it; non-hosts get -1) -> %d.",
                   rounds, kOnlineRoundsToWin);
    }
}

void __fastcall hk_CtrlBattleSync(void* pBattleBase) {
    NekrosGuardBattleTick();
    if (!pBattleBase) {
        oCtrlBattleSync(pBattleBase);
        return;
    }

    auto* pBytes = reinterpret_cast<uint8_t*>(pBattleBase);
    auto* pModalTimer = reinterpret_cast<int32_t*>(pBytes + 0x504);

    uintptr_t pSyncAddr = g_BaseAddress
        ? *reinterpret_cast<uintptr_t*>(g_BaseAddress + StormRva::kGlobalNetFreeBattleSyncPtr)
        : 0;
    auto* pSync = reinterpret_cast<ccNetFreeBattleSync*>(pSyncAddr);
    const bool isSpectator = (pSync && pSync->m_myPlayerIdx == -1);

    if (pSync && pSync->m_coercionReason != 0) {
        if (s_LastLoggedCoercion != pSync->m_coercionReason) {
            s_LastLoggedCoercion = pSync->m_coercionReason;
            LogNetcode("[CtrlBattleSync] CoercionReason=%d detected! (1=Disconnect, 2=Timeout, 3=Desync)",
                       pSync->m_coercionReason);
        }
    }

    if (g_Config.suppress_short_overlay) {
        // Track true consecutive modal stall ticks independently of *pModalTimer (+0x504),
        // because clamping *pModalTimer to 28 previously prevented it from ever reaching `threshold`!
        const int32_t engineTimer = *pModalTimer;
        if (engineTimer <= 0) {
            s_RealModalStallFrames = 0;
        } else {
            ++s_RealModalStallFrames;
        }

        // For spectators: suppress overlay for at least 180 frames (3 seconds),
        // or up to overlay_threshold_frames if configured higher.
        const int32_t threshold = isSpectator
            ? std::max(180, g_Config.overlay_threshold_frames)
            : std::max(30, g_Config.overlay_threshold_frames);

        // Keep +0x504 below 0x1E (30) ONLY while true stall duration < threshold;
        // once threshold is reached, let +0x504 cross 30 naturally so real disconnects show the modal!
        if (s_RealModalStallFrames < threshold && engineTimer >= 28) {
            *pModalTimer = 28;
        }
    } else {
        s_RealModalStallFrames = 0;
    }

    if (pSync && GameTraceOnline()) {
        EnforceBattleRoundsToWin();   // online battles only, before the simulation step of this tick
    }
    oCtrlBattleSync(pBattleBase);
    P2PDiagTick(pSync);
    RoundDiagTick();

    // Telemetry periodic report (every 300 battle ticks = 5 seconds at 60 FPS)
    uint64_t totalTicks = g_Telemetry.totalBattleFrames.fetch_add(1, std::memory_order_relaxed) + 1;
    if (pSync) {
        const bool matchParked = (!pSync->m_bIsStarted || pSync->m_coercionReason != 0 || pSync->m_bSkipStall != 0);
        if (matchParked) {
            g_FramePacerExtraUs.store(0, std::memory_order_relaxed);
        }
        if (pSync->m_bIsStarted && pSync->m_bIsStalled) {
            g_Telemetry.lockstepStallFrames.fetch_add(1, std::memory_order_relaxed);
        }
        if (pSync->m_bIsStarted && pSync->m_pInputBuffer) {
            const int32_t curFrame = pSync->m_pInputBuffer->m_currentSyncFrame;
            if (!isSpectator && !matchParked) {
                g_LastActiveBattleTickMs.store(GetTickCount64(), std::memory_order_relaxed);
            }

            // Classify post-opening stalls: isolated 1-tick stalls spaced > 15 frames apart are
            // peer clock-slip (e.g. 58.8-59.94 Hz vs our exact 60.000 Hz), whereas multi-tick stalls
            // (m_stallFrameCounter >= 2) or bursts (<= 15 f apart) are genuine network jitter/loss.
            if (!matchParked && curFrame >= 45) {
                if (pSync->m_bIsStalled) {
                    if (pSync->m_stallFrameCounter >= 2) {
                        if (pSync->m_stallFrameCounter == 2 && s_PrevTickWasTentativeSlip) {
                            if (s_MatchClockSlipStalls > 0) --s_MatchClockSlipStalls;
                            ++s_MatchNetworkStalls;
                            if (s_WindowSlipStalls > 0) --s_WindowSlipStalls;
                            ++s_WindowNetStalls;
                        }
                        ++s_MatchNetworkStalls;
                        ++s_WindowNetStalls;
                        s_PrevTickWasTentativeSlip = false;
                    } else {
                        const bool isBurst = (curFrame - s_LastSteadyStallFrame) <= 15;
                        if (isBurst) {
                            ++s_MatchNetworkStalls;
                            ++s_WindowNetStalls;
                            s_PrevTickWasTentativeSlip = false;
                        } else {
                            ++s_MatchClockSlipStalls;
                            ++s_WindowSlipStalls;
                            s_PrevTickWasTentativeSlip = true;
                        }
                        s_LastSteadyStallFrame = curFrame;
                    }
                } else {
                    s_PrevTickWasTentativeSlip = false;
                }

                // Damped Clock-Slip Pacer Steering (active 60 FPS battlers only, bounded 0..350 us):
                // Fine +25us lock steps avoid overshooting 59.94Hz VSync peers into dual-pacer ping-pong,
                // while two-zone damped decay (resetting clean-window count on every step and ignoring
                // windows with network stalls) eliminates the 5-second sawtooth stall cycle.
                if (!isSpectator && curFrame >= 60 && GetEngineBattleFps() == 60) {
                    ++s_ClockSyncWindowTicks;
                    if (s_ClockSyncWindowTicks >= 60) {
                        const int32_t curExtra = g_FramePacerExtraUs.load(std::memory_order_relaxed);
                        if (s_WindowSlipStalls >= 1 && s_WindowNetStalls == 0) {
                            s_ClockSyncCleanWindows = 0;
                            const int32_t stepUp    = (s_WindowSlipStalls >= 2) ? 50 : 25;
                            const int32_t nextExtra = std::min<int32_t>(350, curExtra + stepUp);
                            if (nextExtra != curExtra) {
                                g_FramePacerExtraUs.store(nextExtra, std::memory_order_relaxed);
                                if (!s_ClockSyncLoggedOnce) {
                                    s_ClockSyncLoggedOnce = true;
                                    LogNetcode("[ClockSync] Peer running slightly below 60.00Hz (isolated clock-slip, 0 loss) -> FramePacer +%d us/frame (damped lockstep).",
                                               nextExtra);
                                }
                            }
                        } else if (s_WindowSlipStalls == 0 && s_WindowNetStalls == 0) {
                            ++s_ClockSyncCleanWindows;
                            const int32_t holdWindows = (curExtra > 75) ? 8 : 20;
                            const int32_t decayStep   = (curExtra > 75) ? 25 : 10;
                            if (s_ClockSyncCleanWindows >= holdWindows && curExtra > 0) {
                                s_ClockSyncCleanWindows = 0;
                                const int32_t nextExtra = std::max<int32_t>(0, curExtra - decayStep);
                                g_FramePacerExtraUs.store(nextExtra, std::memory_order_relaxed);
                            }
                        } else {
                            // Network jitter/burst window: preserve current clock lock without eroding it
                            s_ClockSyncCleanWindows = 0;
                        }
                        s_ClockSyncWindowTicks = 0;
                        s_WindowSlipStalls     = 0;
                        s_WindowNetStalls      = 0;
                    }
                }
            }

            if (curFrame > s_MatchPeakSyncFrame) {
                s_MatchPeakSyncFrame         = curFrame;
                s_MatchStallsAtPeakFrame     = g_Telemetry.lockstepStallFrames.load(std::memory_order_relaxed) - s_MatchStartStallCount;
                s_MatchNetStallsAtPeakFrame  = s_MatchNetworkStalls;
                s_MatchSlipStallsAtPeakFrame = s_MatchClockSlipStalls;
                if (!s_OpeningSettleCaptured && curFrame >= 45) {
                    s_OpeningSettleCaptured = true;
                    s_OpeningSettleStalls   = s_MatchStallsAtPeakFrame;
                }
            }

            // Real-time intra-match live recalibration with hysteresis across the ENTIRE match (post-opening frame 45):
            // 1) Early fight (<= 15s): triggers on cumulative >= 2.5% net stalls (>= 5 stalls).
            // 2) Mid/late fight (any frame > 3s): 5-second FPS-aware sliding window catches sudden Wi-Fi/route
            //    jitter spikes (>= 4.0% over recent 2..5s span) without dilution.
            // 3) Calm-down hysteresis: after 18 consecutive 1-second buckets with 0 net stalls, releases the
            //    extra CPU spin & redundancy while remaining armed for any subsequent spike.
            if (!isSpectator && !matchParked && s_OpeningSettleCaptured && curFrame >= 45) {
                const bool    is30Fps    = (GetEngineBattleFps() == 30);
                const int32_t sampleStep = is30Fps ? 30 : 60; // 1.0s bucket in both 30 FPS and 60 FPS
                const int32_t evalMinFrm = is30Fps ? 90 : 180;
                const int32_t earlyLimit = is30Fps ? 450 : 900;

                if (s_LiveShieldRingCount == 0 || (curFrame - s_LiveShieldLastSampleFrame) >= sampleStep) {
                    s_LiveShieldLastSampleFrame = curFrame;
                    const int32_t writeIdx = (s_LiveShieldRingHead + s_LiveShieldRingCount) % kLiveShieldRingCap;
                    if (s_LiveShieldRingCount < kLiveShieldRingCap) {
                        ++s_LiveShieldRingCount;
                    } else {
                        s_LiveShieldRingHead = (s_LiveShieldRingHead + 1) % kLiveShieldRingCap;
                    }
                    s_LiveShieldRing[writeIdx] = { curFrame, s_MatchNetworkStalls };

                    if (g_LiveAntiJitterActive.load(std::memory_order_relaxed)) {
                        if (s_MatchNetworkStalls == s_LiveShieldPrevBucketNetStalls) {
                            ++s_LiveShieldCalmSeconds;
                            if (s_LiveShieldCalmSeconds >= 18) {
                                s_LiveShieldCalmSeconds = 0;
                                g_LiveAntiJitterActive.store(false);
                                g_LiveAntiJitterRedundancyDepth.store(std::clamp(g_Config.redundancy_frame_depth, 1, 5));
                                g_LiveAntiJitterSpinUs.store(std::clamp(g_Config.micro_jitter_spin_us, 50, 2000));
                                if (s_LiveShieldEngageLogs <= 2) {
                                    LogNetcode("[AutoTune-Live] Route stabilized (18s with 0 net stalls) -> Jitter Shield relaxed to baseline (armed).");
                                }
                            }
                        } else {
                            s_LiveShieldCalmSeconds = 0;
                        }
                    }
                    s_LiveShieldPrevBucketNetStalls = s_MatchNetworkStalls;
                }

                if (!g_LiveAntiJitterActive.load(std::memory_order_relaxed) &&
                    curFrame >= evalMinFrm &&
                    ((curFrame - s_LastLiveShieldEvalFrame) >= (sampleStep * 3 / 4) || pSync->m_stallFrameCounter == 12)) {
                    s_LastLiveShieldEvalFrame = curFrame;
                    bool     triggerShield    = false;
                    uint64_t triggerNetStalls = 0;
                    int32_t  triggerSpan      = 1;

                    if (!s_EarlyFightEvaluated && curFrame <= earlyLimit) {
                        const uint64_t netStalls = s_MatchNetStallsAtPeakFrame;
                        const int32_t  evalSpan  = std::max(1, curFrame - 45);
                        if (netStalls >= 5 && (static_cast<double>(netStalls) / static_cast<double>(evalSpan)) >= 0.025) {
                            s_EarlyFightEvaluated = true;
                            triggerShield         = true;
                            triggerNetStalls      = netStalls;
                            triggerSpan           = evalSpan;
                        } else if (curFrame == earlyLimit) {
                            s_EarlyFightEvaluated = true;
                        }
                    }

                    if (!triggerShield && s_LiveShieldRingCount >= 2) {
                        const LiveShieldSample& oldest = s_LiveShieldRing[s_LiveShieldRingHead];
                        const int32_t spanFrames       = curFrame - oldest.frame;
                        const uint64_t minWinStalls    = is30Fps ? 6ULL : 12ULL;
                        if (spanFrames >= (sampleStep * 2) && s_MatchNetworkStalls >= oldest.netStalls) {
                            const uint64_t winNetStalls = s_MatchNetworkStalls - oldest.netStalls;
                            if (winNetStalls >= minWinStalls &&
                                (static_cast<double>(winNetStalls) / static_cast<double>(spanFrames)) >= 0.040) {
                                triggerShield    = true;
                                triggerNetStalls = winNetStalls;
                                triggerSpan      = spanFrames;
                            }
                        }
                    }

                    if (triggerShield) {
                        s_LiveShieldCalmSeconds         = 0;
                        s_LiveShieldPrevBucketNetStalls = s_MatchNetworkStalls;
                        g_LiveAntiJitterActive.store(true);
                        const int32_t shieldDepth = (g_Battler0HasMod.load() && g_Battler1HasMod.load()) ? 4 : 3;
                        g_LiveAntiJitterRedundancyDepth.store(shieldDepth);
                        g_LiveAntiJitterSpinUs.store(1600);

                        if (++s_LiveShieldEngageLogs <= 2) {
                            LogNetcode("[AutoTune-Live] Mid-fight network jitter detected (%llu net stalls over %d f, %0.1f%%) -> Max Jitter Shield ENGAGED (Redundancy=%d, Spin=1600us, RTT-Paced FastNACK)!",
                                       static_cast<unsigned long long>(triggerNetStalls),
                                       triggerSpan,
                                       (static_cast<double>(triggerNetStalls) / static_cast<double>(triggerSpan)) * 100.0,
                                       shieldDepth);
                        }
                    }
                }
            }
        }
        if (pSync->m_bIsStarted && (totalTicks % 300 == 0)) {
            const uint64_t personaSaves  = g_Telemetry.personaPageBoundarySaves.load();
            const uint64_t lobbySaves    = g_Telemetry.lobbySlotNullDerefSaves.load();
            const uint64_t vkSaves       = g_Telemetry.virtualKeyboardNullSaves.load();
            const uint64_t sessDiscSaves = g_Telemetry.sessionDisconnectNullSaves.load();
            const uint64_t dupSlotSaves  = g_Telemetry.duplicateLobbySlotSaves.load();
            const uint64_t lobbyWaitSvs  = g_Telemetry.lobbyWaitDeadlockSaves.load();
            const uint64_t chatTplSvs    = g_Telemetry.chatTemplateCrashSaves.load();
            const uint64_t spSkillSvs    = g_Telemetry.spSkillOobSaves.load();
            const uint64_t taskMgrSvs    = g_Telemetry.taskManagerCrashSaves.load();
            const uint64_t vfxCoordSvs   = GetVfxCoordNullSaves();
            const uint64_t netFesSvs     = g_Telemetry.netFesCrashSaves.load();
            const uint64_t totalCrashSvs = personaSaves + lobbySaves + vkSaves + sessDiscSaves + dupSlotSaves + lobbyWaitSvs + chatTplSvs + spSkillSvs + taskMgrSvs + vfxCoordSvs + netFesSvs;
            LogNetcode("[Telemetry] Frame=%d | RTT=%d ms | Delay=%d f | Pkts=%llu (Aux=%llu) | RedundantFrms=%llu | JitterSaved=%llu | FastNACKs=%llu | Stalls=%llu | CrashSaves=%llu (Persona=%llu, LobbySlot=%llu, VKeyboard=%llu, SessDisc=%llu, DupSlot=%llu, LobbyWait=%llu, ChatTpl=%llu, SpSkill=%llu, TaskMgr=%llu, VfxCoord=%llu, NetFes=%llu)",
                       pSync->m_pInputBuffer ? pSync->m_pInputBuffer->m_currentSyncFrame : -1,
                       g_Telemetry.lastRawRttMs.load(),
                       pSync->m_netDelayFrames,
                       static_cast<unsigned long long>(g_Telemetry.packetsBuilt.load()),
                       static_cast<unsigned long long>(g_Telemetry.auxDatagramsSent.load()),
                       static_cast<unsigned long long>(g_Telemetry.redundantFramesSent.load()),
                       static_cast<unsigned long long>(g_Telemetry.jitterPollsRecovered.load()),
                       static_cast<unsigned long long>(g_Telemetry.fastNacksTriggered.load()),
                       static_cast<unsigned long long>(g_Telemetry.lockstepStallFrames.load()),
                       static_cast<unsigned long long>(totalCrashSvs),
                       static_cast<unsigned long long>(personaSaves),
                       static_cast<unsigned long long>(lobbySaves),
                       static_cast<unsigned long long>(vkSaves),
                       static_cast<unsigned long long>(sessDiscSaves),
                       static_cast<unsigned long long>(dupSlotSaves),
                       static_cast<unsigned long long>(lobbyWaitSvs),
                       static_cast<unsigned long long>(chatTplSvs),
                       static_cast<unsigned long long>(spSkillSvs),
                       static_cast<unsigned long long>(taskMgrSvs),
                       static_cast<unsigned long long>(vfxCoordSvs),
                       static_cast<unsigned long long>(netFesSvs));
        }
    }
}

namespace {

struct HookDescriptor {
    const char*    name;
    uintptr_t      rva;
    const uint8_t* expectedPrologue;
    size_t         prologueLen;
    LPVOID         detourFn;
    LPVOID*        origFnOut;
};

bool VerifyAndInstallHook(const HookDescriptor& desc) {
    uintptr_t targetVa = g_BaseAddress + desc.rva;
    const auto* actualBytes = reinterpret_cast<const uint8_t*>(targetVa);

    if (std::memcmp(actualBytes, desc.expectedPrologue, desc.prologueLen) != 0) {
        LogNetcode("[ERROR] Prologue mismatch for %s at VA 0x%llX (RVA 0x%llX)! Refusing to hook.",
                   desc.name,
                   static_cast<unsigned long long>(targetVa),
                   static_cast<unsigned long long>(desc.rva));
        return false;
    }

    MH_STATUS st = MH_CreateHook(reinterpret_cast<LPVOID>(targetVa), desc.detourFn, desc.origFnOut);
    if (st != MH_OK) {
        LogNetcode("[ERROR] MH_CreateHook failed for %s at VA 0x%llX (status=%d)",
                   desc.name, static_cast<unsigned long long>(targetVa), static_cast<int>(st));
        return false;
    }

    st = MH_EnableHook(reinterpret_cast<LPVOID>(targetVa));
    if (st != MH_OK) {
        LogNetcode("[ERROR] MH_EnableHook failed for %s at VA 0x%llX (status=%d)",
                   desc.name, static_cast<unsigned long long>(targetVa), static_cast<int>(st));
        return false;
    }

    LogNetcode("[Hook] Installed %-42s @ VA 0x%llX (RVA 0x%07llX)",
               desc.name,
               static_cast<unsigned long long>(targetVa),
               static_cast<unsigned long long>(desc.rva));
    return true;
}

} // namespace

} // namespace StormInternal

void InitializeNetcodeHooks() {
    using namespace StormInternal;

    // [Update] count this start of a freshly auto-installed version before any hook (crash-at-start rollback).
    AutoUpdateBootCheck();

    QueryPerformanceFrequency(&g_QpcFreq);
    g_BaseAddress = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    LogNetcode("[Init] NSUNSC.exe ImageBase = 0x%llX", static_cast<unsigned long long>(g_BaseAddress));

    // Resolve internal engine helpers
    g_fnInputBufReset            = reinterpret_cast<fnInputBufReset_t>(g_BaseAddress + StormRva::kInputBuf_Reset);
    g_fnInputBufSeedFrames       = reinterpret_cast<fnInputBufSeedFrames_t>(g_BaseAddress + StormRva::kInputBuf_SeedInitialFrames);
    g_fnInputBufGetOrAdvanceSlot = reinterpret_cast<fnInputBufGetOrAdvanceSlot_t>(g_BaseAddress + StormRva::kInputBuf_GetOrAdvanceSlot);
    g_fnFreeSyncExtractFramePkt  = reinterpret_cast<fnFreeSyncExtractFramePkt_t>(g_BaseAddress + StormRva::kFreeSync_ExtractFramePkt);
    g_fnFreeSyncSerializeOneFrm  = reinterpret_cast<fnFreeSyncSerializeOneFrm_t>(g_BaseAddress + StormRva::kFreeSync_SerializeOneFrame);

    // Byte-verify ccNetUDPSocket::Send (RVA 0x11623B0) prologue before resolving pointer
    static constexpr uint8_t kPrologue_UdpSocketSend[] = {
        0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x57, 0x48, 0x83, 0xEC, 0x30
    };
    const auto* udpSendBytes = reinterpret_cast<const uint8_t*>(g_BaseAddress + StormRva::kUdpSocket_Send);
    if (std::memcmp(udpSendBytes, kPrologue_UdpSocketSend, sizeof(kPrologue_UdpSocketSend)) == 0) {
        g_fnUdpSocketSend = reinterpret_cast<fnUdpSocketSend_t>(g_BaseAddress + StormRva::kUdpSocket_Send);
    } else {
        LogNetcode("[WARN] ccNetUDPSocket::Send prologue mismatch @ RVA 0x%llX; auxiliary sends disabled.",
                   static_cast<unsigned long long>(StormRva::kUdpSocket_Send));
    }

    // Byte-verify ccSceneNetworkBattleSyncBase::IsHost (RVA 0x06BAB60) prologue before resolving pointer
    static constexpr uint8_t kPrologue_SyncBaseIsHost[] = {
        0x48, 0x8B, 0x05, 0x59, 0x7E, 0xB0, 0x01, 0x48, 0x8B, 0x88, 0x00, 0x01, 0x00, 0x00, 0x48, 0x85, 0xC9
    };
    const auto* isHostBytes = reinterpret_cast<const uint8_t*>(g_BaseAddress + StormRva::kSyncBase_IsHost);
    if (std::memcmp(isHostBytes, kPrologue_SyncBaseIsHost, sizeof(kPrologue_SyncBaseIsHost)) == 0) {
        g_fnSyncBaseIsHost = reinterpret_cast<fnSyncBaseIsHost_t>(g_BaseAddress + StormRva::kSyncBase_IsHost);
    } else {
        LogNetcode("[WARN] ccSceneNetworkBattleSyncBase::IsHost prologue mismatch @ RVA 0x%llX; using session member fallback.",
                   static_cast<unsigned long long>(StormRva::kSyncBase_IsHost));
    }

    // Byte-verify ccNetLocalInfo::GetSlotArray (RVA 0x061DCA0) prologue before resolving pointer
    static constexpr uint8_t kPrologue_LocalInfoGetSlotArray[] = {
        0x8B, 0x51, 0x24, 0xE9, 0x28, 0x12, 0x00, 0x00
    };
    const auto* slotArrBytes = reinterpret_cast<const uint8_t*>(g_BaseAddress + StormRva::kLocalInfo_GetSlotArray);
    if (std::memcmp(slotArrBytes, kPrologue_LocalInfoGetSlotArray, sizeof(kPrologue_LocalInfoGetSlotArray)) == 0) {
        g_fnLocalInfoGetSlotArray = reinterpret_cast<fnLocalInfoGetSlotArray_t>(g_BaseAddress + StormRva::kLocalInfo_GetSlotArray);
    } else {
        LogNetcode("[WARN] ccNetLocalInfo::GetSlotArray prologue mismatch @ RVA 0x%llX; slot role lookup disabled.",
                   static_cast<unsigned long long>(StormRva::kLocalInfo_GetSlotArray));
    }

    // Byte-verify nuccCriticalSection::Lock (+0x12A7920) & Unlock (+0x12A7990) for ccTaskManager locking
    static constexpr uint8_t kPrologue_NuccCsLock[]   = { 0x83, 0x79, 0x28, 0x00, 0x75, 0x0C, 0x48, 0x8D, 0x0D, 0xDB, 0xD1, 0x8E, 0x00, 0xE9, 0x4E, 0x46 };
    static constexpr uint8_t kPrologue_NuccCsUnlock[] = { 0x83, 0x79, 0x28, 0x00, 0x75, 0x0C, 0x48, 0x8D, 0x0D, 0xAB, 0xD1, 0x8E, 0x00, 0xE9, 0xDE, 0x45 };
    const auto* csLockBytes   = reinterpret_cast<const uint8_t*>(g_BaseAddress + StormRva::kNuccCs_Lock);
    const auto* csUnlockBytes = reinterpret_cast<const uint8_t*>(g_BaseAddress + StormRva::kNuccCs_Unlock);
    if (std::memcmp(csLockBytes, kPrologue_NuccCsLock, sizeof(kPrologue_NuccCsLock)) == 0 &&
        std::memcmp(csUnlockBytes, kPrologue_NuccCsUnlock, sizeof(kPrologue_NuccCsUnlock)) == 0) {
        g_fnNuccCsLock   = reinterpret_cast<fnNuccCsOp_t>(g_BaseAddress + StormRva::kNuccCs_Lock);
        g_fnNuccCsUnlock = reinterpret_cast<fnNuccCsOp_t>(g_BaseAddress + StormRva::kNuccCs_Unlock);
    } else {
        LogNetcode("[WARN] nuccCriticalSection Lock/Unlock prologue mismatch; ccTaskManager CS lock disabled.");
    }
    InitTaskManagerTombstones();

    // Byte-verify ccVirtualKeyboard_Win64::Reset (+0x10C78A0) for safe close on ~ccNetIdSearchState
    static constexpr uint8_t kPrologue_VkWin64Reset[] = {
        0x40, 0x53, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B, 0xD9, 0x48, 0x89, 0x4C, 0x24, 0x30, 0x48, 0x8B
    };
    const auto* vkResetBytes = reinterpret_cast<const uint8_t*>(g_BaseAddress + StormRva::kVirtualKeyboard_Win64Reset);
    if (std::memcmp(vkResetBytes, kPrologue_VkWin64Reset, sizeof(kPrologue_VkWin64Reset)) == 0) {
        g_fnVirtualKeyboardReset = reinterpret_cast<fnVirtualKeyboardReset_t>(g_BaseAddress + StormRva::kVirtualKeyboard_Win64Reset);
    } else {
        LogNetcode("[WARN] ccVirtualKeyboard_Win64::Reset prologue mismatch @ RVA 0x%llX; using direct state=-1 close fallback.",
                   static_cast<unsigned long long>(StormRva::kVirtualKeyboard_Win64Reset));
    }

    // Byte-verify GetKeyboardDevice (+0x120FE30) for automatic m_pKeyboard recovery in ccVirtualKeyboard_Win64
    static constexpr uint8_t kPrologue_GetKeyboardDevice[] = {
        0x48, 0x63, 0xC2, 0x45, 0x33, 0xC0, 0x48, 0x69, 0xD0, 0xB0, 0x00, 0x00, 0x00, 0x48, 0x8D, 0x81
    };
    const auto* getKbdBytes = reinterpret_cast<const uint8_t*>(g_BaseAddress + StormRva::kInput_GetKeyboardDevice);
    if (std::memcmp(getKbdBytes, kPrologue_GetKeyboardDevice, sizeof(kPrologue_GetKeyboardDevice)) == 0) {
        g_fnGetKeyboardDevice = reinterpret_cast<fnGetKeyboardDevice_t>(g_BaseAddress + StormRva::kInput_GetKeyboardDevice);
    }

    // Apply byte-verified local engine bug fixes
    ApplyCrashAndNetcodeBytePatches(
        g_Config.fix_online_persona_crash || g_Config.enable_netcode_overhaul,
        g_Config.enable_netcode_overhaul);

    if (MH_Initialize() != MH_OK) {
        LogNetcode("[ERROR] MinHook initialization failed!");
        return;
    }

    // Exact .pdata-verified prologues from NSUNSC.exe
    static constexpr uint8_t kPrologue_CopyPersonaA[]         = { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20 };
    static constexpr uint8_t kPrologue_CopyPersonaB[]         = { 0x40, 0x53, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B, 0xD9 };
    static constexpr uint8_t kPrologue_GetPersonaWrap[]       = { 0x40, 0x53, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B, 0x19 };
    static constexpr uint8_t kPrologue_KeyboardGetChar[]      = { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20 };
    static constexpr uint8_t kPrologue_KeyboardGetKey[]       = { 0x40, 0x53, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B, 0x05, 0xD3, 0x1E, 0x54, 0x08 };
    static constexpr uint8_t kPrologue_NetIdSearchDtor[]      = { 0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x6C, 0x24, 0x18, 0x56, 0x57, 0x41, 0x56, 0x48, 0x83 };
    static constexpr uint8_t kPrologue_NetIdSearchOnVkFin[]   = { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x48 };
    static constexpr uint8_t kPrologue_SessionSendPkt[]       = { 0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x6C, 0x24, 0x18, 0x57, 0x41, 0x56, 0x41, 0x57, 0x48 };
    static constexpr uint8_t kPrologue_SessionBroadcastPkt[]  = { 0x48, 0x89, 0x5C, 0x24, 0x18, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x57, 0x48, 0x83, 0xEC, 0x20 };
    static constexpr uint8_t kPrologue_CommDestroySockets[]   = { 0x40, 0x53, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B, 0xD9, 0xB9, 0x01, 0x00, 0x00, 0x00, 0xE8, 0x2D };
    static constexpr uint8_t kPrologue_SessionOnMemberLeft[]  = { 0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x6C, 0x24, 0x18, 0x56, 0x57, 0x41, 0x56, 0x48, 0x83 };
    static constexpr uint8_t kPrologue_SessionGetMySlot[]     = { 0x48, 0x8B, 0x49, 0x20, 0x33, 0xD2, 0x48, 0x8D, 0x41, 0x18, 0x48, 0x85, 0xC0, 0x48, 0x0F, 0x44 };
    static constexpr uint8_t kPrologue_SessionSortSlots[]     = { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B, 0x99, 0x00, 0x05, 0x00 };
    static constexpr uint8_t kPrologue_SessionProcessMsgs[]   = { 0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x48, 0x89, 0x7C, 0x24, 0x20, 0x55 };
    static constexpr uint8_t kPrologue_SessionAddMember[]     = { 0x40, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xEC, 0x30, 0x4C, 0x8B, 0xF9, 0x49, 0x8B, 0xE8 };
    static constexpr uint8_t kPrologue_SessionAssignUId[]     = { 0xFF, 0x81, 0x68, 0x01, 0x00, 0x00, 0x8B, 0x81, 0x68, 0x01, 0x00, 0x00, 0x89, 0x02, 0xC3 };
    static constexpr uint8_t kPrologue_SessionInvokeCb[]      = { 0x4C, 0x8B, 0x89, 0x58, 0x06, 0x00, 0x00, 0x49, 0x8B, 0xC9, 0x49, 0x8B, 0x41, 0x08, 0x80, 0x78 };
    static constexpr uint8_t kPrologue_SessionCheckNewMbr[]   = { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x44 };
    static constexpr uint8_t kPrologue_SessionNewMbrAdd[]     = { 0x48, 0x89, 0x5C, 0x24, 0x10, 0x55, 0x56, 0x57, 0x48, 0x81, 0xEC, 0xA0, 0x00, 0x00, 0x00, 0x48 };
    static constexpr uint8_t kPrologue_CustomUpdateBattle[]   = { 0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x6C, 0x24, 0x18, 0x48, 0x89, 0x74, 0x24, 0x20, 0x57 };
    static constexpr uint8_t kPrologue_CustomRecvBattle[]     = { 0x48, 0x89, 0x5C, 0x24, 0x10, 0x4C, 0x89, 0x44, 0x24, 0x18, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41 };
    static constexpr uint8_t kPrologue_CustomUpdateUsers[]    = { 0x48, 0x89, 0x5C, 0x24, 0x20, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57 };
    static constexpr uint8_t kPrologue_TeamGetByIndex[]       = { 0x44, 0x8B, 0xC2, 0x4C, 0x39, 0x41, 0x50 };
    static constexpr uint8_t kPrologue_TeamFindByCharId[]     = { 0x48, 0x8B, 0x49, 0x48, 0x44, 0x8B, 0xCA };
    static constexpr uint8_t kPrologue_TeamFindByIndex[]      = { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x57 };
    static constexpr uint8_t kPrologue_ChatTplClearDynamic[]  = { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x57 };
    static constexpr uint8_t kPrologue_SpSkillLeaf[]          = { 0x4C, 0x8B, 0x49, 0x30, 0x49, 0x8B, 0xC9, 0x49, 0x8B, 0x41, 0x08, 0x80, 0x78, 0x19, 0x00, 0x75 };
    static constexpr uint8_t kPrologue_SpSkillGetMsgId[]      = { 0x48, 0x83, 0xEC, 0x28, 0x4C, 0x8B, 0x59, 0x30, 0x44, 0x8B, 0xD2, 0x49, 0x8B, 0xD3, 0x49, 0x8B };
    static constexpr uint8_t kPrologue_SaveDataSyncShadow[]   = { 0x48, 0x83, 0xEC, 0x28, 0x41, 0xB8, 0x18, 0xE3, 0x09, 0x00, 0x48, 0x8D, 0x15, 0x9F, 0xB2, 0x6E };
    static constexpr uint8_t kPrologue_TaskExec[]             = { 0x83, 0x79, 0x20, 0x00, 0x74, 0x0C, 0x85, 0x51, 0x1C, 0x75, 0x07, 0x48, 0x8B, 0x01, 0x48, 0xFF };
    static constexpr uint8_t kPrologue_TaskMgrAddTask[]       = { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x57 };
    static constexpr uint8_t kPrologue_TaskMgrUpdateRange[]   = { 0x40, 0x56, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xEC, 0x48, 0x41, 0x81, 0xF8, 0x80 };
    static constexpr uint8_t kPrologue_TaskMgrUpdateSingle[]  = { 0x48, 0x89, 0x5C, 0x24, 0x18, 0x55, 0x56, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x8B, 0xF2, 0x41, 0x8B };
    static constexpr uint8_t kPrologue_TaskMgrRemoveTask[]    = { 0x48, 0x85, 0xD2, 0x0F, 0x84, 0xEE, 0x00, 0x00, 0x00, 0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89 };
    static constexpr uint8_t kPrologue_TaskMgrDeleteAll[]     = { 0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x6C, 0x24, 0x18, 0x48, 0x89, 0x74, 0x24, 0x20, 0x57 };
    static constexpr uint8_t kPrologue_EvergreenFesCtor[]     = { 0x48, 0x89, 0x5C, 0x24, 0x20, 0x48, 0x89, 0x4C, 0x24, 0x08, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41 };
    static constexpr uint8_t kPrologue_EvergreenFesDtor[]     = { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x48 };
    static constexpr uint8_t kPrologue_NetFesCtor[]           = { 0x48, 0x89, 0x4C, 0x24, 0x08, 0x53, 0x55, 0x56, 0x57, 0x41, 0x56, 0x48, 0x83, 0xEC, 0x30, 0x48 };
    static constexpr uint8_t kPrologue_NetFesDtor[]           = { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x48 };
    static constexpr uint8_t kPrologue_TaskCertainExeSDtor[]  = { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x8B, 0xDA, 0x48, 0x8B, 0xF9 };

    static constexpr uint8_t kPrologue_CtrlBattleSync[]       = { 0x48, 0x89, 0x74, 0x24, 0x10, 0x57, 0x48, 0x83, 0xEC, 0x30 };
    static constexpr uint8_t kPrologue_CalcNetFrame[]         = { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20 };
    static constexpr uint8_t kPrologue_SetupFrameSync[]       = { 0x48, 0x89, 0x74, 0x24, 0x10, 0x57, 0x48, 0x83, 0xEC, 0x20 };
    static constexpr uint8_t kPrologue_UpdateMemberDly[]      = { 0x40, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x83, 0x79, 0x4C, 0x00 };
    static constexpr uint8_t kPrologue_BuildSendPacket[]      = { 0x40, 0x53, 0x55, 0x41, 0x56, 0x48, 0x83, 0xEC, 0x60 };
    static constexpr uint8_t kPrologue_SendSpectatorPkt[]     = { 0x48, 0x89, 0x5C, 0x24, 0x18, 0x48, 0x89, 0x6C, 0x24, 0x20, 0x57, 0x48, 0x83, 0xEC, 0x50 };
    static constexpr uint8_t kPrologue_SendWatcherRelayPkt[]  = { 0x40, 0x56, 0x48, 0x81, 0xEC, 0x10, 0x01, 0x00, 0x00 };
    static constexpr uint8_t kPrologue_ReceivePackets[]       = { 0x48, 0x89, 0x5C, 0x24, 0x20, 0x55, 0x56, 0x57, 0x41, 0x55 };
    static constexpr uint8_t kPrologue_ReceiveWatcherPkts[]   = { 0x40, 0x55, 0x56, 0x57, 0x41, 0x55, 0x48, 0x8D, 0xAC, 0x24, 0x78, 0xF8, 0xFF, 0xFF };
    static constexpr uint8_t kPrologue_SyncBaseInit[]         = { 0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x6C, 0x24, 0x18 };
    static constexpr uint8_t kPrologue_RecvHostWorstRtt[]     = { 0x48, 0x89, 0x5C, 0x24, 0x10, 0x57, 0x48, 0x83, 0xEC, 0x20 };
    static constexpr uint8_t kPrologue_RecvClientRtt[]        = { 0x48, 0x89, 0x5C, 0x24, 0x10, 0x55, 0x56, 0x57, 0x41, 0x54 };
    static constexpr uint8_t kPrologue_ReliableSend[]         = { 0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x6C, 0x24, 0x18 };
    static constexpr uint8_t kPrologue_NuccD3D11Present[]     = { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B, 0xD9 };
    static constexpr uint8_t kPrologue_NuccGetTimeUs[]        = { 0x48, 0x89, 0x5C, 0x24, 0x20, 0x55, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8D, 0x0D, 0xBB, 0x7E, 0x91 };
    static constexpr uint8_t kPrologue_NuccGetTimeMs[]        = { 0x48, 0x89, 0x5C, 0x24, 0x20, 0x55, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8D, 0x0D, 0x9B, 0x7D, 0x91 };

    int installedCount = 0;
    int expectedCount  = 0;

    if (g_Config.enable_low_latency_render || g_Config.enable_scheduler_boost || g_Config.enable_precision_frame_pacer) {
        const HookDescriptor renderHook = {
            "nuccD3D11Device::Present (LowLatency)",
            StormRva::kNuccD3D11_Present,
            kPrologue_NuccD3D11Present,
            sizeof(kPrologue_NuccD3D11Present),
            reinterpret_cast<LPVOID>(&hk_NuccD3D11Present),
            reinterpret_cast<LPVOID*>(&oNuccD3D11Present)
        };
        ++expectedCount;
        if (VerifyAndInstallHook(renderHook)) {
            ++installedCount;
        }
    }

    if (g_Config.enable_scheduler_boost || g_Config.enable_precision_frame_pacer) {
        const HookDescriptor timerHooks[] = {
            { "nuccTimer::GetTimeUs (ZeroCore0Pin)", StormRva::kNuccTimer_GetTimeUs, kPrologue_NuccGetTimeUs, sizeof(kPrologue_NuccGetTimeUs), reinterpret_cast<LPVOID>(&hk_NuccGetTimeUs), reinterpret_cast<LPVOID*>(&oNuccGetTimeUs) },
            { "nuccTimer::GetTimeMs (ZeroCore0Pin)", StormRva::kNuccTimer_GetTimeMs, kPrologue_NuccGetTimeMs, sizeof(kPrologue_NuccGetTimeMs), reinterpret_cast<LPVOID>(&hk_NuccGetTimeMs), reinterpret_cast<LPVOID*>(&oNuccGetTimeMs) },
        };
        expectedCount += static_cast<int>(std::size(timerHooks));
        for (const auto& h : timerHooks) {
            if (VerifyAndInstallHook(h)) {
                ++installedCount;
            }
        }
    }

    if (g_Config.fix_online_persona_crash || g_Config.enable_netcode_overhaul) {
        const HookDescriptor crashFixHooks[] = {
            { "Steam::GetFriendPersonaName (SafeRing)",      StormRva::kSteam_GetFriendPersonaName,      kPrologue_GetPersonaWrap,      sizeof(kPrologue_GetPersonaWrap),      reinterpret_cast<LPVOID>(&hk_SteamGetFriendPersonaName),        reinterpret_cast<LPVOID*>(&oSteamGetPersonaWrapper) },
            { "Steam::CopyFriendPersonaNameA (+0x10BAD24)",  StormRva::kSteam_CopyFriendPersonaNameA,    kPrologue_CopyPersonaA,        sizeof(kPrologue_CopyPersonaA),        reinterpret_cast<LPVOID>(&hk_SteamCopyFriendPersonaNameA),     reinterpret_cast<LPVOID*>(&oSteamCopyPersonaA) },
            { "Steam::CopyFriendPersonaNameB (+0x0847A67)",  StormRva::kSteam_CopyFriendPersonaNameB,    kPrologue_CopyPersonaB,        sizeof(kPrologue_CopyPersonaB),        reinterpret_cast<LPVOID>(&hk_SteamCopyFriendPersonaNameB),     reinterpret_cast<LPVOID*>(&oSteamCopyPersonaB) },
            { "Input::KeyboardGetPressedKey (+0x120FFB5)",   StormRva::kInput_KeyboardGetPressedKey,     kPrologue_KeyboardGetKey,      sizeof(kPrologue_KeyboardGetKey),      reinterpret_cast<LPVOID>(&hk_KeyboardGetPressedKey),         reinterpret_cast<LPVOID*>(&oKeyboardGetPressedKey) },
            { "Input::KeyboardGetPressedChar (+0x120FEE0)",  StormRva::kInput_KeyboardGetPressedChar,    kPrologue_KeyboardGetChar,     sizeof(kPrologue_KeyboardGetChar),     reinterpret_cast<LPVOID>(&hk_KeyboardGetPressedChar),        reinterpret_cast<LPVOID*>(&oKeyboardGetPressedChar) },
            { "NetIdSearch::~ccNetIdSearchState (+0x16FBB0)",StormRva::kNetIdSearch_Dtor,                kPrologue_NetIdSearchDtor,     sizeof(kPrologue_NetIdSearchDtor),     reinterpret_cast<LPVOID>(&hk_NetIdSearchStateDtor),          reinterpret_cast<LPVOID*>(&oNetIdSearchDtor) },
            { "NetIdSearch::OnVkFinish (+0x170878)",         StormRva::kNetIdSearch_OnVkFinish,          kPrologue_NetIdSearchOnVkFin,  sizeof(kPrologue_NetIdSearchOnVkFin),  reinterpret_cast<LPVOID>(&hk_NetIdSearchStateOnVkFinish),    reinterpret_cast<LPVOID*>(&oNetIdSearchOnVkFinish) },
            { "SessionComm::SendPacket (+0x1169290)",        StormRva::kSessionComm_SendPacket,          kPrologue_SessionSendPkt,      sizeof(kPrologue_SessionSendPkt),      reinterpret_cast<LPVOID>(&hk_SessionCommSendPacket),         reinterpret_cast<LPVOID*>(&oSessionCommSendPkt) },
            { "SessionComm::BroadcastPacket (+0x1169310)",   StormRva::kSessionComm_BroadcastPacket,     kPrologue_SessionBroadcastPkt, sizeof(kPrologue_SessionBroadcastPkt), reinterpret_cast<LPVOID>(&hk_SessionCommBroadcastPacket),    reinterpret_cast<LPVOID*>(&oSessionCommBroadcastPkt) },
            { "SessionComm::DestroySockets (+0x117116C)",    StormRva::kSessionComm_DestroySockets,      kPrologue_CommDestroySockets,  sizeof(kPrologue_CommDestroySockets),  reinterpret_cast<LPVOID>(&hk_SessionCommDestroySockets),     reinterpret_cast<LPVOID*>(&oSessionCommDestroySockets) },
            { "Session::OnMemberLeft (+0x113D1E0)",          StormRva::kSession_OnMemberLeft,            kPrologue_SessionOnMemberLeft, sizeof(kPrologue_SessionOnMemberLeft), reinterpret_cast<LPVOID>(&hk_SessionOnMemberLeft),           reinterpret_cast<LPVOID*>(&oSessionOnMemberLeft) },
            { "Session::GetMySlot (+0x10B8E20)",             StormRva::kSession_GetMySlot,               kPrologue_SessionGetMySlot,    sizeof(kPrologue_SessionGetMySlot),    reinterpret_cast<LPVOID>(&hk_SessionGetMySlot),              reinterpret_cast<LPVOID*>(&oSessionGetMySlot) },
            { "Session::SortSlotsAndRefresh (+0x113FA50)",   StormRva::kSession_SortSlots,               kPrologue_SessionSortSlots,    sizeof(kPrologue_SessionSortSlots),    reinterpret_cast<LPVOID>(&hk_SessionSortSlotsAndRefreshMySlot), reinterpret_cast<LPVOID*>(&oSessionSortSlots) },
            { "Session::ProcessMessages (+0x116DAE0)",       StormRva::kSession_ProcessMessages,         kPrologue_SessionProcessMsgs,  sizeof(kPrologue_SessionProcessMsgs),  reinterpret_cast<LPVOID>(&hk_SessionProcessReceivedMessages), reinterpret_cast<LPVOID*>(&oSessionProcessMsgs) },
            { "Session::AddMemberToTable (+0x113AF60)",      StormRva::kSessionData_AddMember,           kPrologue_SessionAddMember,    sizeof(kPrologue_SessionAddMember),    reinterpret_cast<LPVOID>(&hk_SessionAddMemberToTable),       reinterpret_cast<LPVOID*>(&oSessionAddMember) },
            { "Session::AssignNextUId (+0x113B3C0)",         StormRva::kSession_AssignNextUId,           kPrologue_SessionAssignUId,    sizeof(kPrologue_SessionAssignUId),    reinterpret_cast<LPVOID>(&hk_SessionAssignNextUId),          reinterpret_cast<LPVOID*>(&oSessionAssignNextUId) },
            { "Session::InvokeCallback (+0x113D840)",        StormRva::kSession_InvokeCallback,          kPrologue_SessionInvokeCb,     sizeof(kPrologue_SessionInvokeCb),     reinterpret_cast<LPVOID>(&hk_SessionInvokeCallback),         reinterpret_cast<LPVOID*>(&oSessionInvokeCallback) },
            { "Session::CheckExistingNewMbr (+0x113C8B0)",   StormRva::kSession_CheckExistingNewMbr,     kPrologue_SessionCheckNewMbr,  sizeof(kPrologue_SessionCheckNewMbr),  reinterpret_cast<LPVOID>(&hk_SessionCheckExistingNewMember), reinterpret_cast<LPVOID*>(&oSessionCheckNewMember) },
            { "Session::NewMemberTblAdd (+0x1169E20)",       StormRva::kSession_NewMemberTblAdd,       kPrologue_SessionNewMbrAdd,    sizeof(kPrologue_SessionNewMbrAdd),    reinterpret_cast<LPVOID>(&hk_SessionNewMemberTblAdd),        reinterpret_cast<LPVOID*>(&oSessionNewMemberTblAdd) },
            { "CustomLobby::UpdateBattleTable (+0x00F4310)", StormRva::kCustomLobby_UpdateBattleTable,   kPrologue_CustomUpdateBattle,  sizeof(kPrologue_CustomUpdateBattle),  reinterpret_cast<LPVOID>(&hk_CustomLobbyUpdateBattleTable),  reinterpret_cast<LPVOID*>(&oCustomLobbyUpdateBattleTbl) },
            { "CustomLobby::RecvBattleTable (+0x00F6F30)",   StormRva::kCustomLobby_RecvBattleTable,     kPrologue_CustomRecvBattle,    sizeof(kPrologue_CustomRecvBattle),    reinterpret_cast<LPVOID>(&hk_CustomLobbyRecvBattleTable),    reinterpret_cast<LPVOID*>(&oCustomLobbyRecvBattleTbl) },
            { "CustomLobbyUi::UpdateUserList (+0x00FF810)",  StormRva::kCustomLobbyUi_UpdateUserList,    kPrologue_CustomUpdateUsers,   sizeof(kPrologue_CustomUpdateUsers),   reinterpret_cast<LPVOID>(&hk_CustomLobbyUiUpdateUserList),   reinterpret_cast<LPVOID*>(&oCustomLobbyUiUpdateUsers) },
            { "TeamContainer::GetByIndex (+0x094B3ED)",      StormRva::kTeamContainer_GetByIndex,        kPrologue_TeamGetByIndex,      sizeof(kPrologue_TeamGetByIndex),      reinterpret_cast<LPVOID>(&hk_TeamContainerGetByIndex),       reinterpret_cast<LPVOID*>(&oTeamContainerGetByIndex) },
            { "TeamContainer::FindByCharId (+0x094B837)",    StormRva::kTeamContainer_FindByCharId,      kPrologue_TeamFindByCharId,    sizeof(kPrologue_TeamFindByCharId),    reinterpret_cast<LPVOID>(&hk_TeamContainerFindByCharId),     reinterpret_cast<LPVOID*>(&oTeamContainerFindByCharId) },
            { "TeamContainer::FindByIndex (+0x094B8D8)",     StormRva::kTeamContainer_FindByIndex,       kPrologue_TeamFindByIndex,     sizeof(kPrologue_TeamFindByIndex),     reinterpret_cast<LPVOID>(&hk_TeamContainerFindByIndex),      reinterpret_cast<LPVOID*>(&oTeamContainerFindByIndex) },
            { "ChatTemplate::ClearDynamic (+0x0150C90)",     StormRva::kChatTemplate_ClearDynamic,      kPrologue_ChatTplClearDynamic, sizeof(kPrologue_ChatTplClearDynamic), reinterpret_cast<LPVOID>(&hk_ChatTemplateClearDynamic),      reinterpret_cast<LPVOID*>(&oChatTemplateClearDynamic) },
            { "SpSkill::GetFloatParam1 (+0x0702220)",        StormRva::kSpSkill_GetFloatParam1,         kPrologue_SpSkillLeaf,         sizeof(kPrologue_SpSkillLeaf),         reinterpret_cast<LPVOID>(&hk_SpSkillGetFloatParam1),         reinterpret_cast<LPVOID*>(&oSpSkillGetFloatParam1) },
            { "SpSkill::GetFloatParam2 (+0x0702270)",        StormRva::kSpSkill_GetFloatParam2,         kPrologue_SpSkillLeaf,         sizeof(kPrologue_SpSkillLeaf),         reinterpret_cast<LPVOID>(&hk_SpSkillGetFloatParam2),         reinterpret_cast<LPVOID*>(&oSpSkillGetFloatParam2) },
            { "SpSkill::GetMsgIdPtr (+0x07022C0)",           StormRva::kSpSkill_GetMsgIdPtr,            kPrologue_SpSkillLeaf,         sizeof(kPrologue_SpSkillLeaf),         reinterpret_cast<LPVOID>(&hk_SpSkillGetMsgIdPtr),            reinterpret_cast<LPVOID*>(&oSpSkillGetMsgIdPtr) },
            { "SpSkill::GetDwordParam (+0x0702310)",         StormRva::kSpSkill_GetDwordParam,          kPrologue_SpSkillLeaf,         sizeof(kPrologue_SpSkillLeaf),         reinterpret_cast<LPVOID>(&hk_SpSkillGetDwordParam),          reinterpret_cast<LPVOID*>(&oSpSkillGetDwordParam) },
            { "SpSkill::GetMessageId (+0x0702400)",          StormRva::kSpSkill_GetMessageId,           kPrologue_SpSkillGetMsgId,     sizeof(kPrologue_SpSkillGetMsgId),     reinterpret_cast<LPVOID>(&hk_SpSkillGetMessageId),           reinterpret_cast<LPVOID*>(&oSpSkillGetMessageId) },
            { "SaveData::SyncShadow (+0x0AEED10)",           StormRva::kSaveData_SyncShadow,            kPrologue_SaveDataSyncShadow,  sizeof(kPrologue_SaveDataSyncShadow),  reinterpret_cast<LPVOID>(&hk_SaveDataSyncShadow),            reinterpret_cast<LPVOID*>(&oSaveDataSyncShadow) },
            { "ccTask::Exec (+0x0109C8E0)",                  StormRva::kTask_Exec,                      kPrologue_TaskExec,            sizeof(kPrologue_TaskExec),            reinterpret_cast<LPVOID>(&hk_TaskExec),                      reinterpret_cast<LPVOID*>(&oTaskExec) },
            { "ccTaskManager::AddTask (+0x10D6200)",         StormRva::kTaskMgr_AddTask,                kPrologue_TaskMgrAddTask,      sizeof(kPrologue_TaskMgrAddTask),      reinterpret_cast<LPVOID>(&hk_TaskMgrAddTask),                reinterpret_cast<LPVOID*>(&oTaskMgrAddTask) },
            { "ccTaskManager::UpdateRange (+0x10D6740)",     StormRva::kTaskMgr_UpdateRange,            kPrologue_TaskMgrUpdateRange,  sizeof(kPrologue_TaskMgrUpdateRange),  reinterpret_cast<LPVOID>(&hk_TaskMgrUpdateRange),            reinterpret_cast<LPVOID*>(&oTaskMgrUpdateRange) },
            { "ccTaskManager::UpdateSinglePar (+0x10D6AA0)", StormRva::kTaskMgr_UpdateSingleParallel,   kPrologue_TaskMgrUpdateSingle, sizeof(kPrologue_TaskMgrUpdateSingle), reinterpret_cast<LPVOID>(&hk_TaskMgrUpdateSingleParallel),   reinterpret_cast<LPVOID*>(&oTaskMgrUpdateSinglePar) },
            { "ccTaskManager::RemoveTask (+0x10D6FE0)",      StormRva::kTaskMgr_RemoveTask,             kPrologue_TaskMgrRemoveTask,   sizeof(kPrologue_TaskMgrRemoveTask),   reinterpret_cast<LPVOID>(&hk_TaskMgrRemoveTask),             reinterpret_cast<LPVOID*>(&oTaskMgrRemoveTask) },
            { "ccTaskManager::DeleteAllTasks (+0x10D70E0)",  StormRva::kTaskMgr_DeleteAllTasks,         kPrologue_TaskMgrDeleteAll,    sizeof(kPrologue_TaskMgrDeleteAll),    reinterpret_cast<LPVOID>(&hk_TaskMgrDeleteAllTasks),         reinterpret_cast<LPVOID*>(&oTaskMgrDeleteAllTasks) },
            { "EvergreenFes::ctor (+0x0B64080)",             StormRva::kEvergreenFes_Ctor,              kPrologue_EvergreenFesCtor,    sizeof(kPrologue_EvergreenFesCtor),    reinterpret_cast<LPVOID>(&hk_EvergreenFesCtor),              reinterpret_cast<LPVOID*>(&oEvergreenFesCtor) },
            { "EvergreenFes::~dtor (+0x0B64C40)",            StormRva::kEvergreenFes_Dtor,              kPrologue_EvergreenFesDtor,    sizeof(kPrologue_EvergreenFesDtor),    reinterpret_cast<LPVOID>(&hk_EvergreenFesDtor),              reinterpret_cast<LPVOID*>(&oEvergreenFesDtor) },
            { "NetFes::ctor (+0x0B6DE00)",                   StormRva::kNetFes_Ctor,                    kPrologue_NetFesCtor,          sizeof(kPrologue_NetFesCtor),          reinterpret_cast<LPVOID>(&hk_NetFesCtor),                    reinterpret_cast<LPVOID*>(&oNetFesCtor) },
            { "NetFes::~dtor (+0x0B6E420)",                  StormRva::kNetFes_Dtor,                    kPrologue_NetFesDtor,          sizeof(kPrologue_NetFesDtor),          reinterpret_cast<LPVOID>(&hk_NetFesDtor),                    reinterpret_cast<LPVOID*>(&oNetFesDtor) },
            { "ccTaskCertainExe::sdtor (+0x0B6530B)",        StormRva::kTaskCertainExe_SDtor,           kPrologue_TaskCertainExeSDtor, sizeof(kPrologue_TaskCertainExeSDtor), reinterpret_cast<LPVOID>(&hk_TaskCertainExeSDtor),           reinterpret_cast<LPVOID*>(&oTaskCertainExeSDtor) },
        };
        expectedCount += static_cast<int>(std::size(crashFixHooks));
        for (const auto& h : crashFixHooks) {
            if (VerifyAndInstallHook(h)) {
                ++installedCount;
            }
        }
    }

    if (g_Config.enable_netcode_overhaul) {
        const HookDescriptor netcodeHooks[] = {
            { "BattleBase::CtrlBattleSync",                 StormRva::kBattleBase_CtrlBattleSync,       kPrologue_CtrlBattleSync,    sizeof(kPrologue_CtrlBattleSync),    reinterpret_cast<LPVOID>(&hk_CtrlBattleSync),            reinterpret_cast<LPVOID*>(&oCtrlBattleSync) },
            { "ccNetFreeBattleSync::CalcNetFrameByRtt",     StormRva::kFreeSync_CalcNetFrameByRtt,      kPrologue_CalcNetFrame,      sizeof(kPrologue_CalcNetFrame),      reinterpret_cast<LPVOID>(&hk_CalcNetFrameByRtt),         reinterpret_cast<LPVOID*>(&oCalcNetFrameByRtt) },
            { "ccNetFreeBattleSync::SetupFrameSync",        StormRva::kFreeSync_SetupFrameSync,         kPrologue_SetupFrameSync,    sizeof(kPrologue_SetupFrameSync),    reinterpret_cast<LPVOID>(&hk_SetupFrameSyncAndBuffers),  reinterpret_cast<LPVOID*>(&oSetupFrameSync) },
            { "ccNetFreeBattleSync::UpdateMemberDelay",     StormRva::kFreeSync_UpdateMemberDelay,      kPrologue_UpdateMemberDly,   sizeof(kPrologue_UpdateMemberDly),   reinterpret_cast<LPVOID>(&hk_UpdateMemberCountAndDelay), reinterpret_cast<LPVOID*>(&oUpdateMemberDelay) },
            { "ccNetFreeBattleSync::BuildSendPacket",       StormRva::kFreeSync_BuildSendPacket,        kPrologue_BuildSendPacket,   sizeof(kPrologue_BuildSendPacket),   reinterpret_cast<LPVOID>(&hk_BuildBattlerSendPacket),    reinterpret_cast<LPVOID*>(&oBuildSendPacket) },
            { "ccNetFreeBattleSync::SendSpectatorPacket",   StormRva::kFreeSync_SendSpectatorPacket,    kPrologue_SendSpectatorPkt,  sizeof(kPrologue_SendSpectatorPkt),  reinterpret_cast<LPVOID>(&hk_SendSpectatorPacket),       reinterpret_cast<LPVOID*>(&oSendSpectatorPacket) },
            { "ccNetFreeBattleSync::SendWatcherRelayPacket",StormRva::kFreeSync_SendWatcherRelayPacket, kPrologue_SendWatcherRelayPkt,sizeof(kPrologue_SendWatcherRelayPkt),reinterpret_cast<LPVOID>(&hk_SendWatcherRelayPacket),   reinterpret_cast<LPVOID*>(&oSendWatcherRelayPacket) },
            { "ccNetFreeBattleSync::ReceivePackets",        StormRva::kFreeSync_ReceivePackets,         kPrologue_ReceivePackets,    sizeof(kPrologue_ReceivePackets),    reinterpret_cast<LPVOID>(&hk_ReceivePackets),            reinterpret_cast<LPVOID*>(&oReceivePackets) },
            { "ccNetFreeBattleSync::ReceiveWatcherPackets", StormRva::kFreeSync_ReceiveWatcherPackets,  kPrologue_ReceiveWatcherPkts,sizeof(kPrologue_ReceiveWatcherPkts),reinterpret_cast<LPVOID>(&hk_ReceiveWatcherPackets),     reinterpret_cast<LPVOID*>(&oReceiveWatcherPackets) },
            { "ccSceneNetworkBattleSyncBase::Initialize",   StormRva::kSyncBase_Initialize,             kPrologue_SyncBaseInit,      sizeof(kPrologue_SyncBaseInit),      reinterpret_cast<LPVOID>(&hk_SyncBase_Initialize),       reinterpret_cast<LPVOID*>(&oSyncBaseInit) },
            { "ccSceneNetworkBattleSyncBase::RecvHostRTT",  StormRva::kSyncBase_RecvHostWorstRTT,       kPrologue_RecvHostWorstRtt,  sizeof(kPrologue_RecvHostWorstRtt),  reinterpret_cast<LPVOID>(&hk_SyncBase_RecvHostWorstRTT), reinterpret_cast<LPVOID*>(&oSyncBaseRecvHostWorstRtt) },
            { "ccSceneNetworkBattleSyncBase::RecvPeerRTT",  StormRva::kSyncBase_RecvClientRTT,          kPrologue_RecvClientRtt,     sizeof(kPrologue_RecvClientRtt),     reinterpret_cast<LPVOID>(&hk_SyncBase_RecvClientRTT),    reinterpret_cast<LPVOID*>(&oSyncBaseRecvClientRtt) },
            { "ccNetReliableSendPacket",                    StormRva::kNetReliableSendPacket,           kPrologue_ReliableSend,      sizeof(kPrologue_ReliableSend),      reinterpret_cast<LPVOID>(&hk_NetReliableSendPacket),     reinterpret_cast<LPVOID*>(&oNetReliableSendPacket) },
        };
        expectedCount += static_cast<int>(std::size(netcodeHooks));
        for (const auto& h : netcodeHooks) {
            if (VerifyAndInstallHook(h)) {
                ++installedCount;
            }
        }

        // [GameTrace] TEMPORARY league diagnostics (see block above hk_CtrlBattleSync).
        ResolveGameTraceRdataRange();
        const HookDescriptor traceHooks[] = {
            { "Game::DebugPrintf (trace -> log)",           kRva_GameDebugPrintf,    kPrologue_GameDebugPrintf,    sizeof(kPrologue_GameDebugPrintf),    reinterpret_cast<LPVOID>(&hk_GameDebugPrintf),    reinterpret_cast<LPVOID*>(&oGameDebugPrintf) },
            { "ccSceneFreeBattleNextRound::CtrlState",      kRva_NextRoundCtrlState, kPrologue_NextRoundCtrlState, sizeof(kPrologue_NextRoundCtrlState), reinterpret_cast<LPVOID>(&hk_NextRoundCtrlState), reinterpret_cast<LPVOID*>(&oNextRoundCtrl) },
            { "ccUiFlash::InvokeMethod (round HUD trace)",  kRva_UiInvokeMethod,     kPrologue_UiInvokeMethod,     sizeof(kPrologue_UiInvokeMethod),     reinterpret_cast<LPVOID>(&hk_UiInvoke),           reinterpret_cast<LPVOID*>(&oUiInvoke) },
            { "CtrlAct BETWEEN_ROUND_LOSER (RoundFix)",     kRva_BetweenRoundLoserAct, kPrologue_BetweenRoundLoserAct, sizeof(kPrologue_BetweenRoundLoserAct), reinterpret_cast<LPVOID>(&hk_BetweenRoundLoserAct), reinterpret_cast<LPVOID*>(&oBetweenRoundLoserAct) },
            { "ccPlayer::ChangeAction (RoundDiag)",         kRva_ChangeActionCore,   kPrologue_ChangeActionCore,   sizeof(kPrologue_ChangeActionCore),   reinterpret_cast<LPVOID>(&hk_ChangeActionCore),   reinterpret_cast<LPVOID*>(&oChangeActionCore) },
            { "ccNetCommunicateUserInfo::Update (FpsFix)",  kRva_UserInfoUpdate,     kPrologue_UserInfoUpdate,     sizeof(kPrologue_UserInfoUpdate),     reinterpret_cast<LPVOID>(&hk_UserInfoUpdate),     reinterpret_cast<LPVOID*>(&oUserInfoUpdate) },
        };
        expectedCount += static_cast<int>(std::size(traceHooks));
        for (const auto& h : traceHooks) {
            if (VerifyAndInstallHook(h)) {
                ++installedCount;
            }
        }
        LogNetcode("[LeagueFix] Build 12 + StartRepair: AutoUpdate (see [Update]) | FpsFix (one slow frame no longer forces 30 FPS, see [FpsFix]) | GrabPic (see [GrabPic]) | FileDump/FileMod (see [FileDump] [FileMod]) | InputFix (two opposite directions -> neutral on both PCs, keyboard desync) ON | parallel-group delay = game rule + repair | RoundsFix (rounds-to-win = 2 on every PC) ON | RoundFix (get-up rescue) %s | game trace .rdata=[+0x%llX..+0x%llX)",
                   oBetweenRoundLoserAct ? "ON" : "OFF (hook failed)",
                   static_cast<unsigned long long>(s_RdataBegin ? s_RdataBegin - g_BaseAddress : 0),
                   static_cast<unsigned long long>(s_RdataEnd ? s_RdataEnd - g_BaseAddress : 0));
    }

    InstallLobbyWaitDeadlockHooks(&installedCount, &expectedCount);
    InstallFileModHooks(&installedCount, &expectedCount);
    InstallNekrosGuard(&installedCount, &expectedCount);
    InstallGrabOverlay(oChangeActionCore != nullptr, oNuccD3D11Present != nullptr);
    LogNetcode("[Init] %d/%d .pdata-verified hooks active.", installedCount, expectedCount);
    StartAutoUpdate();
    ApplyProcessGamingBoost();
    ApplyWifiGamingLowLatencyMode(true);
}

void ShutdownNetcodeHooks(bool processTerminating) {
    using namespace StormInternal;

    ShutdownWifiGamingLowLatencyMode(processTerminating);
    ShutdownProcessGamingBoost(processTerminating);
    if (!processTerminating) {
        MH_DisableHook(MH_ALL_HOOKS);
        MH_Uninitialize();
        RemoveNetFesLambdaVtableGuards();
        RemoveVfxCoordNullFixBridges();
        RemoveLobbySlotNullFixBridge();
        RestoreVerifiedBytePatches();
    }
}

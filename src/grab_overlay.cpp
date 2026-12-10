#include "netcode_internal.h"

#include <objbase.h>
#pragma comment(lib, "gdi32.lib")
#include <d3d11.h>
#include <dxgi.h>
#include <wincodec.h>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <memory>
#include <new>
#include <string>
#include <vector>

// ============================================================================
// [GrabPic] Full-screen picture when a grab (throw) connects
//
// Purely visual and local: the picture is drawn by THIS PC on top of the finished frame, right before
// nuccD3D11Device::Present. Nothing of the game's simulation is read-modified-written, so online matches
// stay in sync (the opponent simply does not see the picture).
//
// Trigger (NSUNSC.exe 1.71, ccPlayerMain):
//   - A grab attempt is PL_ACT_THROW_BEGIN (0x48).
//   - When it connects, the game (+0x9B5550) switches the attacker to PL_ACT_DIRECTION_ATK (0x4F) while the
//     current action is still THROW_BEGIN. Every action request goes through ChangeAction (+0x9E7C50, already
//     hooked for RoundDiag), so "current 0x48 -> requested 0x4F" = the grab connected.
//   - The grab sequence ends when the attacker leaves DIRECTION_ATK.
// Character code of a player: chara id [ch + 0xE64] and variant [ch + 0xE70] looked up in the game's
// code table (+0x1886EC0: 253 x {rcode*, code*, int id, int variant}), e.g. (3, 0) = "2ssk".
//
// Files (next to NSUNSC.exe):
//   mod_overlay\grab.png   (or grab.jpg / grab.jpeg / grab.bmp) - the picture. Without it nothing is installed.
//   mod_overlay\grab.ini   - optional settings ([Grab] section, see DefaultSettings below).
// ============================================================================

namespace StormInternal {

namespace {

// ---- game data (NSUNSC.exe 1.71) -------------------------------------------------------------------------
constexpr uintptr_t kRva_CharaCodeTable  = 0x1886EC0; // 253 x 24 bytes
constexpr uint32_t  kCharaCodeCount      = 0xFD;
constexpr uintptr_t kRva_ActionNameTable = 0x204DC90; // 325 x 32 bytes, +0 = const char* "PL_ACT_..."
constexpr int32_t   kActionNameCount     = 325;
constexpr size_t    kChr_CharaId         = 0xE64;
constexpr size_t    kChr_CharaVariant    = 0xE70;
constexpr size_t    kNucc_Device         = 0x48;
constexpr size_t    kNucc_SwapChain      = 0x60;

constexpr int32_t kAct_ThrowBegin   = 0x48;
constexpr int32_t kAct_DirectionAtk = 0x4F;
constexpr int32_t kAct_DirectionDmg = 0x50;
constexpr int32_t kAct_DmgRestraint = 0x2D;

// ---- settings ----------------------------------------------------------------------------------------------
enum class When { Hit, End };
enum class Fit { Contain, Cover, Stretch };

struct Settings {
    std::vector<std::string> chars;      // lower-case character codes; empty = every character
    uint32_t showMs      = 2500;         // maximum time on screen
    uint32_t minShowMs   = 700;          // shown at least this long even if the grab ends earlier
    uint32_t fadeInMs    = 120;
    uint32_t fadeOutMs   = 350;
    bool     endWithGrab = true;         // start fading out as soon as the grab sequence ends
    When     when        = When::Hit;    // Hit = when the grab connects, End = when the grab sequence ends
    bool     onAttempt   = false;        // also on grab attempts that miss (PL_ACT_THROW_BEGIN)
    Fit      fit         = Fit::Contain;
    float    background  = 1.0f;         // opacity of the black background behind the picture (0..1)
    bool     diag        = true;         // [GrabDiag] lines around grabs in storm_netcode.log
};

Settings     s_Settings;
bool         s_Enabled = false;
std::wstring s_PicturePath;
std::wstring s_PictureName;

// ---- picture (decoded by a worker thread) ------------------------------------------------------------------
struct Picture {
    std::unique_ptr<uint8_t[]> bgra;
    uint32_t w = 0;
    uint32_t h = 0;
};
Picture          s_Picture;
std::atomic<int> s_PictureState{0}; // 0 = not loaded, 1 = loading, 2 = ready, 3 = failed

// ---- timing ---------------------------------------------------------------------------------------------------
std::atomic<int64_t>  s_ShowStartQpc{0};  // 0 = nothing on screen
std::atomic<int64_t>  s_EndRequestQpc{0}; // grab sequence ended at this time (0 = not yet)
std::atomic<uint32_t> s_ShowCount{0};
std::atomic<bool>     s_FirstDrawLogged{false};

// ---- per-team grab state + diagnostics ------------------------------------------------------------------------
struct TeamGrab {
    void* ch      = nullptr;
    bool  inGrab  = false;
    bool  matched = false;
};
SRWLOCK  s_GrabLock = SRWLOCK_INIT;
TeamGrab s_Grab[2];
std::atomic<int64_t> s_DiagUntilQpc{0}; // log every leader action until then (set by a grab attempt)
uint32_t s_DiagLines    = 0;
constexpr uint32_t kMaxDiagLines = 400;

int64_t QpcNow() noexcept {
    LARGE_INTEGER t{};
    QueryPerformanceCounter(&t);
    return t.QuadPart;
}

double QpcToMs(int64_t delta) noexcept {
    LARGE_INTEGER f{};
    QueryPerformanceFrequency(&f);
    return f.QuadPart ? (static_cast<double>(delta) * 1000.0 / static_cast<double>(f.QuadPart)) : 0.0;
}

int64_t MsToQpc(uint32_t ms) noexcept {
    LARGE_INTEGER f{};
    QueryPerformanceFrequency(&f);
    return static_cast<int64_t>(f.QuadPart) * ms / 1000;
}

// ---- safe reads (no C++ objects in these functions: SEH) -------------------------------------------------------
bool SafeReadI32(const void* base, size_t off, int32_t* out) noexcept {
    if (reinterpret_cast<uintptr_t>(base) < 0x10000) return false;
    __try {
        *out = *reinterpret_cast<const int32_t*>(static_cast<const uint8_t*>(base) + off);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool SafeReadPtr(const void* base, size_t off, void** out) noexcept {
    if (reinterpret_cast<uintptr_t>(base) < 0x10000) return false;
    __try {
        *out = *reinterpret_cast<void* const*>(static_cast<const uint8_t*>(base) + off);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool SafeCopyCStr(const char* src, char* dst, size_t cap) noexcept {
    if (!dst || cap == 0) return false;
    dst[0] = '\0';
    if (reinterpret_cast<uintptr_t>(src) < 0x10000) return false;
    __try {
        size_t i = 0;
        for (; i + 1 < cap && src[i]; ++i) dst[i] = src[i];
        dst[i] = '\0';
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        dst[0] = '\0';
        return false;
    }
}

bool SafeReadCodeEntry(uint32_t index, const char** code, int32_t* id, int32_t* variant) noexcept {
    __try {
        const uint8_t* e = reinterpret_cast<const uint8_t*>(g_BaseAddress + kRva_CharaCodeTable + static_cast<uintptr_t>(index) * 24);
        *code    = *reinterpret_cast<const char* const*>(e + 8);
        *id      = *reinterpret_cast<const int32_t*>(e + 0x10);
        *variant = *reinterpret_cast<const int32_t*>(e + 0x14);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// "2ssk" etc.; "?" when unknown.
void CharaCodeOf(const void* ch, char* out, size_t cap) noexcept {
    std::snprintf(out, cap, "?");
    int32_t id = -1;
    int32_t variant = -1;
    if (!g_BaseAddress || !SafeReadI32(ch, kChr_CharaId, &id) || !SafeReadI32(ch, kChr_CharaVariant, &variant)) return;
    for (uint32_t i = 0; i < kCharaCodeCount; ++i) {
        const char* code = nullptr;
        int32_t eid = 0;
        int32_t evar = 0;
        if (!SafeReadCodeEntry(i, &code, &eid, &evar)) return;
        if (eid == id && evar == variant && code) {
            char tmp[16] = {};
            if (SafeCopyCStr(code, tmp, sizeof(tmp)) && tmp[0]) {
                std::snprintf(out, cap, "%s", tmp);
            }
            return;
        }
    }
    std::snprintf(out, cap, "id%d/%d", id, variant);
}

void ActionNameOf(int32_t action, char* out, size_t cap) noexcept {
    std::snprintf(out, cap, "ACT_%d", action);
    if (!g_BaseAddress || action < 0 || action >= kActionNameCount) return;
    void* p = nullptr;
    if (!SafeReadPtr(reinterpret_cast<const void*>(g_BaseAddress + kRva_ActionNameTable + static_cast<uintptr_t>(action) * 32), 0, &p)) return;
    char tmp[64] = {};
    if (!SafeCopyCStr(static_cast<const char*>(p), tmp, sizeof(tmp)) || !tmp[0]) return;
    const char* name = tmp;
    if (std::strncmp(name, "PL_ACT_", 7) == 0) name += 7;
    std::snprintf(out, cap, "%s", name);
}

std::string ToLowerAscii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

bool CharacterSelected(const char* code) {
    if (s_Settings.chars.empty()) return true;
    const std::string c = ToLowerAscii(code ? code : "");
    for (const auto& want : s_Settings.chars) {
        if (want == c) return true;
    }
    return false;
}

// ---- show / hide -----------------------------------------------------------------------------------------------
void ShowPicture(const char* why) noexcept {
    if (s_PictureState.load(std::memory_order_acquire) != 2) {
        LogNetcode("[GrabPic] %s, but the picture is not loaded (see the [GrabPic] lines at start-up).", why);
        return;
    }
    s_EndRequestQpc.store(0, std::memory_order_release);
    s_ShowStartQpc.store(QpcNow(), std::memory_order_release);
    const uint32_t n = s_ShowCount.fetch_add(1) + 1;
    if (n <= 30 || (n % 50) == 0) {
        LogNetcode("[GrabPic] #%u %s -> picture on screen.", n, why);
    }
}

void RequestPictureEnd() noexcept {
    if (s_ShowStartQpc.load(std::memory_order_acquire) == 0) return;
    int64_t expected = 0;
    s_EndRequestQpc.compare_exchange_strong(expected, QpcNow());
}

// Alpha of the picture at "now". done = the picture has fully faded out.
void ComputeAlpha(int64_t now, int64_t start, int64_t endReq, float* alpha, bool* done) noexcept {
    const double fadeIn  = (s_Settings.fadeInMs  > 0) ? s_Settings.fadeInMs  : 1.0;
    const double fadeOut = (s_Settings.fadeOutMs > 0) ? s_Settings.fadeOutMs : 1.0;
    double show = s_Settings.showMs;
    if (show < fadeIn + fadeOut) show = fadeIn + fadeOut;

    const double t = QpcToMs(now - start);
    double fadeStart = show - fadeOut;
    if (endReq != 0) {
        double te = QpcToMs(endReq - start);
        if (te < static_cast<double>(s_Settings.minShowMs)) te = s_Settings.minShowMs;
        if (te < fadeStart) fadeStart = te;
    }
    auto fadeInAlpha = [&](double x) {
        const double a = x / fadeIn;
        return a < 0.0 ? 0.0 : (a > 1.0 ? 1.0 : a);
    };
    double a = 0.0;
    if (t < fadeStart) {
        a = fadeInAlpha(t);
    } else {
        a = fadeInAlpha(fadeStart) * (1.0 - (t - fadeStart) / fadeOut);
    }
    if (a < 0.0) a = 0.0;
    *alpha = static_cast<float>(a);
    *done  = (t >= fadeStart && a <= 0.0) || t > show + 2000.0 || t < -1000.0;
}

// ---- picture loading (WIC, worker thread with its own COM apartment) ------------------------------------------
// CLSIDs/IIDs written out here so no extra import library is needed.
const GUID kClsidWicImagingFactory = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
const GUID kWicPixelFormat32bppBGRA = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0f } };
constexpr uint32_t kMaxPictureSide = 4096;

template <typename T>
void SafeRelease(T*& p) noexcept {
    if (p) {
        p->Release();
        p = nullptr;
    }
}

HRESULT DecodePicture(const wchar_t* path, Picture* out) {
    IWICImagingFactory*    factory   = nullptr;
    IWICBitmapDecoder*     decoder   = nullptr;
    IWICBitmapFrameDecode* frame     = nullptr;
    IWICFormatConverter*   converter = nullptr;
    IWICBitmapScaler*      scaler    = nullptr;

    HRESULT hr = CoCreateInstance(kClsidWicImagingFactory, nullptr, CLSCTX_INPROC_SERVER, __uuidof(IWICImagingFactory),
                                  reinterpret_cast<void**>(&factory));
    if (SUCCEEDED(hr)) hr = factory->CreateDecoderFromFilename(path, nullptr, GENERIC_READ, WICDecodeMetadataCacheOnDemand, &decoder);
    if (SUCCEEDED(hr)) hr = decoder->GetFrame(0, &frame);
    if (SUCCEEDED(hr)) hr = factory->CreateFormatConverter(&converter);
    if (SUCCEEDED(hr)) hr = converter->Initialize(frame, kWicPixelFormat32bppBGRA, WICBitmapDitherTypeNone, nullptr, 0.0, WICBitmapPaletteTypeCustom);

    UINT w = 0;
    UINT h = 0;
    if (SUCCEEDED(hr)) hr = converter->GetSize(&w, &h);
    if (SUCCEEDED(hr) && (w == 0 || h == 0)) hr = E_FAIL;

    IWICBitmapSource* source = converter;
    if (SUCCEEDED(hr) && (w > kMaxPictureSide || h > kMaxPictureSide)) {
        const double k  = (w >= h) ? static_cast<double>(kMaxPictureSide) / w : static_cast<double>(kMaxPictureSide) / h;
        const UINT   nw = static_cast<UINT>(w * k) ? static_cast<UINT>(w * k) : 1;
        const UINT   nh = static_cast<UINT>(h * k) ? static_cast<UINT>(h * k) : 1;
        hr = factory->CreateBitmapScaler(&scaler);
        if (SUCCEEDED(hr)) hr = scaler->Initialize(converter, nw, nh, WICBitmapInterpolationModeFant);
        if (SUCCEEDED(hr)) {
            source = scaler;
            w      = nw;
            h      = nh;
        }
    }

    if (SUCCEEDED(hr)) {
        const size_t bytes = static_cast<size_t>(w) * h * 4;
        std::unique_ptr<uint8_t[]> buf(new (std::nothrow) uint8_t[bytes]);
        if (!buf) {
            hr = E_OUTOFMEMORY;
        } else {
            hr = source->CopyPixels(nullptr, w * 4, static_cast<UINT>(bytes), buf.get());
            if (SUCCEEDED(hr)) {
                out->bgra = std::move(buf);
                out->w    = w;
                out->h    = h;
            }
        }
    }

    SafeRelease(scaler);
    SafeRelease(converter);
    SafeRelease(frame);
    SafeRelease(decoder);
    SafeRelease(factory);
    return hr;
}

DWORD WINAPI PictureLoaderThread(LPVOID) {
    const HRESULT hrCo = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    Picture pic;
    const HRESULT hr = DecodePicture(s_PicturePath.c_str(), &pic);
    if (SUCCEEDED(hrCo)) CoUninitialize();

    if (FAILED(hr)) {
        s_PictureState.store(3, std::memory_order_release);
        LogNetcode("[GrabPic] Could not read mod_overlay\\%ls (error 0x%08X). Use a normal PNG/JPG/BMP picture. Picture OFF.",
                   s_PictureName.c_str(), static_cast<unsigned>(hr));
        return 0;
    }
    s_Picture = std::move(pic);
    s_PictureState.store(2, std::memory_order_release);
    LogNetcode("[GrabPic] Picture mod_overlay\\%ls loaded: %ux%u.", s_PictureName.c_str(), s_Picture.w, s_Picture.h);
    return 0;
}

// ---- D3D11 drawing --------------------------------------------------------------------------------------------
using fnD3DCompile_t = HRESULT(WINAPI*)(LPCVOID, SIZE_T, LPCSTR, const D3D_SHADER_MACRO*, ID3DInclude*, LPCSTR, LPCSTR, UINT, UINT,
                                        ID3DBlob**, ID3DBlob**);

const char kOverlayHlsl[] =
    "cbuffer OverlayCB : register(b0) { float4 g_Rect; float4 g_Color; float4 g_Misc; };\n"
    "Texture2D g_Tex : register(t0);\n"
    "SamplerState g_Smp : register(s0);\n"
    "struct VSOut { float4 pos : SV_Position; float2 uv : TEXCOORD0; };\n"
    "VSOut VSMain(uint id : SV_VertexID) {\n"
    "    float2 t = float2((float)(id & 1u), (float)(id >> 1));\n"
    "    VSOut o;\n"
    "    o.pos = float4(lerp(g_Rect.x, g_Rect.z, t.x), lerp(g_Rect.y, g_Rect.w, t.y), 0.0, 1.0);\n"
    "    o.uv  = float2(t.x, 1.0 - t.y);\n"
    "    return o;\n"
    "}\n"
    "float4 PSMain(VSOut i) : SV_Target {\n"
    "    float4 c = (g_Misc.x > 0.5) ? g_Tex.Sample(g_Smp, i.uv) : float4(1.0, 1.0, 1.0, 1.0);\n"
    "    return float4(c.rgb * g_Color.rgb, c.a * g_Color.a);\n"
    "}\n";

struct OverlayConstants {
    float rect[4];  // x0, y0, x1, y1 in clip space (y up)
    float color[4]; // rgb multiplier, alpha
    float misc[4];  // x > 0.5: sample the picture
};

struct Gfx {
    ID3D11Device*             dev   = nullptr; // not owned (the game's device)
    ID3D11DeviceContext*      ctx   = nullptr;
    ID3D11VertexShader*       vs    = nullptr;
    ID3D11PixelShader*        ps    = nullptr;
    ID3D11Buffer*             cb    = nullptr;
    ID3D11BlendState*         blend = nullptr;
    ID3D11RasterizerState*    rs    = nullptr;
    ID3D11DepthStencilState*  dss   = nullptr;
    ID3D11SamplerState*       smp   = nullptr;
    bool                      coreReady  = false;
    bool                      failed     = false; // pipeline could not be created: no overlays this session
    // grab picture
    ID3D11Texture2D*          tex   = nullptr;
    ID3D11ShaderResourceView* srv   = nullptr;
    bool                      picFailed  = false;
    // toast (text panel, e.g. "restart the game to apply the update")
    ID3D11Texture2D*          toastTex = nullptr;
    ID3D11ShaderResourceView* toastSrv = nullptr;
    uint32_t                  toastW   = 0;
    uint32_t                  toastH   = 0;
};
Gfx s_Gfx;

void ReleaseGfx() noexcept {
    SafeRelease(s_Gfx.toastSrv);
    SafeRelease(s_Gfx.toastTex);
    SafeRelease(s_Gfx.srv);
    SafeRelease(s_Gfx.tex);
    SafeRelease(s_Gfx.smp);
    SafeRelease(s_Gfx.dss);
    SafeRelease(s_Gfx.rs);
    SafeRelease(s_Gfx.blend);
    SafeRelease(s_Gfx.cb);
    SafeRelease(s_Gfx.ps);
    SafeRelease(s_Gfx.vs);
    SafeRelease(s_Gfx.ctx);
    s_Gfx.dev       = nullptr;
    s_Gfx.coreReady = false;
    s_Gfx.failed    = false;
    s_Gfx.picFailed = false;
    s_Gfx.toastW = s_Gfx.toastH = 0;
}

bool GfxFail(const char* what, HRESULT hr) noexcept {
    LogNetcode("[GrabPic] D3D11 setup failed at %s (0x%08X) -> on-screen overlays OFF for this session (the game is not affected).", what,
               static_cast<unsigned>(hr));
    s_Gfx.failed = true;
    return false;
}

bool CompileShader(fnD3DCompile_t compile, const char* entry, const char* target, ID3DBlob** blob) noexcept {
    ID3DBlob* errors = nullptr;
    const HRESULT hr = compile(kOverlayHlsl, sizeof(kOverlayHlsl) - 1, "grab_overlay", nullptr, nullptr, entry, target, 0, 0, blob, &errors);
    if (FAILED(hr)) {
        LogNetcode("[GrabPic] Shader %s failed (0x%08X): %s", entry, static_cast<unsigned>(hr),
                   errors ? static_cast<const char*>(errors->GetBufferPointer()) : "(no message)");
        SafeRelease(errors);
        return false;
    }
    SafeRelease(errors);
    return true;
}

// Shaders + states, shared by the grab picture and the toast.
bool EnsureGfxCore(ID3D11Device* dev) noexcept {
    if (s_Gfx.dev != dev) ReleaseGfx();
    if (s_Gfx.coreReady) return true;
    if (s_Gfx.failed) return false;
    s_Gfx.dev = dev;

    dev->GetImmediateContext(&s_Gfx.ctx);
    if (!s_Gfx.ctx) return GfxFail("GetImmediateContext", E_FAIL);

    // D3DCompile of the real system d3dcompiler_47.dll, through this DLL's own forwarding export.
    const auto compile = reinterpret_cast<fnD3DCompile_t>(GetProcAddress(g_hSelfModule, "D3DCompile"));
    if (!compile) return GfxFail("GetProcAddress(D3DCompile)", E_FAIL);

    ID3DBlob* vsBlob = nullptr;
    ID3DBlob* psBlob = nullptr;
    if (!CompileShader(compile, "VSMain", "vs_4_0", &vsBlob)) return GfxFail("VS compile", E_FAIL);
    if (!CompileShader(compile, "PSMain", "ps_4_0", &psBlob)) {
        SafeRelease(vsBlob);
        return GfxFail("PS compile", E_FAIL);
    }
    HRESULT hr = dev->CreateVertexShader(vsBlob->GetBufferPointer(), vsBlob->GetBufferSize(), nullptr, &s_Gfx.vs);
    if (SUCCEEDED(hr)) hr = dev->CreatePixelShader(psBlob->GetBufferPointer(), psBlob->GetBufferSize(), nullptr, &s_Gfx.ps);
    SafeRelease(vsBlob);
    SafeRelease(psBlob);
    if (FAILED(hr)) return GfxFail("CreateShader", hr);

    D3D11_BUFFER_DESC cbd = {};
    cbd.ByteWidth = sizeof(OverlayConstants);
    cbd.Usage     = D3D11_USAGE_DEFAULT;
    cbd.BindFlags = D3D11_BIND_CONSTANT_BUFFER;
    hr = dev->CreateBuffer(&cbd, nullptr, &s_Gfx.cb);
    if (FAILED(hr)) return GfxFail("CreateBuffer", hr);

    D3D11_BLEND_DESC bd = {};
    bd.RenderTarget[0].BlendEnable           = TRUE;
    bd.RenderTarget[0].SrcBlend              = D3D11_BLEND_SRC_ALPHA;
    bd.RenderTarget[0].DestBlend             = D3D11_BLEND_INV_SRC_ALPHA;
    bd.RenderTarget[0].BlendOp               = D3D11_BLEND_OP_ADD;
    bd.RenderTarget[0].SrcBlendAlpha         = D3D11_BLEND_ONE;
    bd.RenderTarget[0].DestBlendAlpha        = D3D11_BLEND_INV_SRC_ALPHA;
    bd.RenderTarget[0].BlendOpAlpha          = D3D11_BLEND_OP_ADD;
    bd.RenderTarget[0].RenderTargetWriteMask = D3D11_COLOR_WRITE_ENABLE_ALL;
    hr = dev->CreateBlendState(&bd, &s_Gfx.blend);
    if (FAILED(hr)) return GfxFail("CreateBlendState", hr);

    D3D11_RASTERIZER_DESC rd = {};
    rd.FillMode        = D3D11_FILL_SOLID;
    rd.CullMode        = D3D11_CULL_NONE;
    rd.DepthClipEnable = TRUE;
    hr = dev->CreateRasterizerState(&rd, &s_Gfx.rs);
    if (FAILED(hr)) return GfxFail("CreateRasterizerState", hr);

    D3D11_DEPTH_STENCIL_DESC dd = {};
    dd.DepthEnable    = FALSE;
    dd.DepthWriteMask = D3D11_DEPTH_WRITE_MASK_ZERO;
    dd.DepthFunc      = D3D11_COMPARISON_ALWAYS;
    dd.StencilEnable  = FALSE;
    dd.FrontFace.StencilFailOp = dd.FrontFace.StencilDepthFailOp = dd.FrontFace.StencilPassOp = D3D11_STENCIL_OP_KEEP;
    dd.FrontFace.StencilFunc   = D3D11_COMPARISON_ALWAYS;
    dd.BackFace                = dd.FrontFace;
    hr = dev->CreateDepthStencilState(&dd, &s_Gfx.dss);
    if (FAILED(hr)) return GfxFail("CreateDepthStencilState", hr);

    D3D11_SAMPLER_DESC sd = {};
    sd.Filter         = D3D11_FILTER_MIN_MAG_MIP_LINEAR;
    sd.AddressU       = D3D11_TEXTURE_ADDRESS_CLAMP;
    sd.AddressV       = D3D11_TEXTURE_ADDRESS_CLAMP;
    sd.AddressW       = D3D11_TEXTURE_ADDRESS_CLAMP;
    sd.ComparisonFunc = D3D11_COMPARISON_ALWAYS;
    sd.MaxLOD         = 0.0f;
    hr = dev->CreateSamplerState(&sd, &s_Gfx.smp);
    if (FAILED(hr)) return GfxFail("CreateSamplerState", hr);

    s_Gfx.coreReady = true;
    return true;
}

ID3D11ShaderResourceView* MakeTexture(const uint8_t* bgra, uint32_t w, uint32_t h, ID3D11Texture2D** tex) noexcept {
    D3D11_TEXTURE2D_DESC td = {};
    td.Width            = w;
    td.Height           = h;
    td.MipLevels        = 1;
    td.ArraySize        = 1;
    td.Format           = DXGI_FORMAT_B8G8R8A8_UNORM;
    td.SampleDesc.Count = 1;
    td.Usage            = D3D11_USAGE_IMMUTABLE;
    td.BindFlags        = D3D11_BIND_SHADER_RESOURCE;
    D3D11_SUBRESOURCE_DATA init = {};
    init.pSysMem     = bgra;
    init.SysMemPitch = w * 4;
    ID3D11ShaderResourceView* srv = nullptr;
    if (FAILED(s_Gfx.dev->CreateTexture2D(&td, &init, tex)) || !*tex) return nullptr;
    if (FAILED(s_Gfx.dev->CreateShaderResourceView(*tex, nullptr, &srv))) {
        SafeRelease(*tex);
        return nullptr;
    }
    return srv;
}

bool EnsurePictureTexture() noexcept {
    if (s_Gfx.srv) return true;
    if (s_Gfx.picFailed || s_PictureState.load(std::memory_order_acquire) != 2) return false;
    s_Gfx.srv = MakeTexture(s_Picture.bgra.get(), s_Picture.w, s_Picture.h, &s_Gfx.tex);
    if (!s_Gfx.srv) {
        LogNetcode("[GrabPic] Could not create the picture texture (%ux%u) -> grab picture OFF.", s_Picture.w, s_Picture.h);
        s_Gfx.picFailed = true;
        return false;
    }
    return true;
}

// ---- toast: a text panel rendered with GDI on the caller's thread, uploaded on the render thread ---------------------
struct ToastPixels {
    std::unique_ptr<uint8_t[]> bgra;
    uint32_t w = 0;
    uint32_t h = 0;
};
SRWLOCK              s_ToastLock = SRWLOCK_INIT;
ToastPixels          s_ToastPending;
std::atomic<bool>    s_ToastNew{false};
std::atomic<int64_t> s_ToastStartQpc{0};
std::atomic<uint32_t> s_ToastShowMs{12000};

void UpdateToastTexture() noexcept {
    if (!s_ToastNew.exchange(false)) return;
    ToastPixels px;
    AcquireSRWLockExclusive(&s_ToastLock);
    px = std::move(s_ToastPending);
    ReleaseSRWLockExclusive(&s_ToastLock);
    if (!px.bgra) return;
    SafeRelease(s_Gfx.toastSrv);
    SafeRelease(s_Gfx.toastTex);
    s_Gfx.toastSrv = MakeTexture(px.bgra.get(), px.w, px.h, &s_Gfx.toastTex);
    s_Gfx.toastW   = s_Gfx.toastSrv ? px.w : 0;
    s_Gfx.toastH   = s_Gfx.toastSrv ? px.h : 0;
}

// Fade in 250 ms, hold, fade out 600 ms.
float ToastAlpha(int64_t now, int64_t start, bool* done) noexcept {
    const double t     = QpcToMs(now - start);
    const double total = s_ToastShowMs.load();
    *done = t >= total || t < -1000.0;
    if (*done) return 0.0f;
    double a = t / 250.0;
    if (a > 1.0) a = 1.0;
    const double out = (total - t) / 600.0;
    if (out < a) a = out;
    return static_cast<float>(a < 0.0 ? 0.0 : a);
}

DXGI_FORMAT RtvFormatFor(DXGI_FORMAT f) noexcept {
    switch (f) {
        case DXGI_FORMAT_R8G8B8A8_TYPELESS:     return DXGI_FORMAT_R8G8B8A8_UNORM;
        case DXGI_FORMAT_B8G8R8A8_TYPELESS:     return DXGI_FORMAT_B8G8R8A8_UNORM;
        case DXGI_FORMAT_R10G10B10A2_TYPELESS:  return DXGI_FORMAT_R10G10B10A2_UNORM;
        case DXGI_FORMAT_R16G16B16A16_TYPELESS: return DXGI_FORMAT_R16G16B16A16_FLOAT;
        default:                                return DXGI_FORMAT_UNKNOWN; // not typeless: default view
    }
}

// Everything the overlay changes in the immediate context, restored afterwards (same set as Dear ImGui's DX11 backend
// plus hull/domain shaders and the render targets).
struct SavedState {
    UINT                      viewportCount = D3D11_VIEWPORT_AND_SCISSORRECT_OBJECT_COUNT_PER_PIPELINE;
    D3D11_VIEWPORT            viewports[D3D11_VIEWPORT_AND_SCISSORRECT_OBJECT_COUNT_PER_PIPELINE] = {};
    ID3D11RasterizerState*    rs = nullptr;
    ID3D11BlendState*         blend = nullptr;
    FLOAT                     blendFactor[4] = {};
    UINT                      sampleMask = 0;
    ID3D11DepthStencilState*  dss = nullptr;
    UINT                      stencilRef = 0;
    ID3D11ShaderResourceView* psSrv = nullptr;
    ID3D11SamplerState*       psSmp = nullptr;
    ID3D11Buffer*             psCb = nullptr;
    ID3D11Buffer*             vsCb = nullptr;
    ID3D11PixelShader*        ps = nullptr;
    ID3D11VertexShader*       vs = nullptr;
    ID3D11GeometryShader*     gs = nullptr;
    ID3D11HullShader*         hs = nullptr;
    ID3D11DomainShader*       ds = nullptr;
    UINT                      psInstCount = 256;
    UINT                      vsInstCount = 256;
    UINT                      gsInstCount = 256;
    ID3D11ClassInstance*      psInst[256] = {};
    ID3D11ClassInstance*      vsInst[256] = {};
    ID3D11ClassInstance*      gsInst[256] = {};
    D3D11_PRIMITIVE_TOPOLOGY  topology = D3D11_PRIMITIVE_TOPOLOGY_UNDEFINED;
    ID3D11InputLayout*        layout = nullptr;
    ID3D11RenderTargetView*   rtvs[D3D11_SIMULTANEOUS_RENDER_TARGET_COUNT] = {};
    ID3D11DepthStencilView*   dsv = nullptr;
};
SavedState s_Saved; // render thread only

void BackupState(ID3D11DeviceContext* c, SavedState& s) noexcept {
    s.viewportCount = D3D11_VIEWPORT_AND_SCISSORRECT_OBJECT_COUNT_PER_PIPELINE;
    c->RSGetViewports(&s.viewportCount, s.viewports);
    c->RSGetState(&s.rs);
    c->OMGetBlendState(&s.blend, s.blendFactor, &s.sampleMask);
    c->OMGetDepthStencilState(&s.dss, &s.stencilRef);
    c->OMGetRenderTargets(D3D11_SIMULTANEOUS_RENDER_TARGET_COUNT, s.rtvs, &s.dsv);
    c->PSGetShaderResources(0, 1, &s.psSrv);
    c->PSGetSamplers(0, 1, &s.psSmp);
    c->PSGetConstantBuffers(0, 1, &s.psCb);
    c->VSGetConstantBuffers(0, 1, &s.vsCb);
    s.psInstCount = s.vsInstCount = s.gsInstCount = 256;
    c->PSGetShader(&s.ps, s.psInst, &s.psInstCount);
    c->VSGetShader(&s.vs, s.vsInst, &s.vsInstCount);
    c->GSGetShader(&s.gs, s.gsInst, &s.gsInstCount);
    c->HSGetShader(&s.hs, nullptr, nullptr);
    c->DSGetShader(&s.ds, nullptr, nullptr);
    c->IAGetPrimitiveTopology(&s.topology);
    c->IAGetInputLayout(&s.layout);
}

void RestoreState(ID3D11DeviceContext* c, SavedState& s) noexcept {
    c->RSSetViewports(s.viewportCount, s.viewports);
    c->RSSetState(s.rs);                      SafeRelease(s.rs);
    c->OMSetBlendState(s.blend, s.blendFactor, s.sampleMask); SafeRelease(s.blend);
    c->OMSetDepthStencilState(s.dss, s.stencilRef);          SafeRelease(s.dss);
    c->OMSetRenderTargets(D3D11_SIMULTANEOUS_RENDER_TARGET_COUNT, s.rtvs, s.dsv);
    for (auto& r : s.rtvs) SafeRelease(r);
    SafeRelease(s.dsv);
    c->PSSetShaderResources(0, 1, &s.psSrv);  SafeRelease(s.psSrv);
    c->PSSetSamplers(0, 1, &s.psSmp);         SafeRelease(s.psSmp);
    c->PSSetConstantBuffers(0, 1, &s.psCb);   SafeRelease(s.psCb);
    c->VSSetConstantBuffers(0, 1, &s.vsCb);   SafeRelease(s.vsCb);
    c->PSSetShader(s.ps, s.psInst, s.psInstCount); SafeRelease(s.ps);
    for (UINT i = 0; i < s.psInstCount && i < 256; ++i) SafeRelease(s.psInst[i]);
    c->VSSetShader(s.vs, s.vsInst, s.vsInstCount); SafeRelease(s.vs);
    for (UINT i = 0; i < s.vsInstCount && i < 256; ++i) SafeRelease(s.vsInst[i]);
    c->GSSetShader(s.gs, s.gsInst, s.gsInstCount); SafeRelease(s.gs);
    for (UINT i = 0; i < s.gsInstCount && i < 256; ++i) SafeRelease(s.gsInst[i]);
    c->HSSetShader(s.hs, nullptr, 0);         SafeRelease(s.hs);
    c->DSSetShader(s.ds, nullptr, 0);         SafeRelease(s.ds);
    c->IASetPrimitiveTopology(s.topology);
    c->IASetInputLayout(s.layout);            SafeRelease(s.layout);
}

void DrawQuad(ID3D11DeviceContext* c, const float rect[4], float r, float g, float b, float a, bool textured) noexcept {
    OverlayConstants k = {};
    for (int i = 0; i < 4; ++i) k.rect[i] = rect[i];
    k.color[0] = r;
    k.color[1] = g;
    k.color[2] = b;
    k.color[3] = a;
    k.misc[0]  = textured ? 1.0f : 0.0f;
    c->UpdateSubresource(s_Gfx.cb, 0, nullptr, &k, 0, 0);
    c->Draw(4, 0);
}

// Draws the grab picture (pictureAlpha > 0) and/or the toast (toastAlpha > 0) on top of the finished frame.
void DrawOverlays(IDXGISwapChain* swapChain, float pictureAlpha, float toastAlpha) noexcept {
    ID3D11Texture2D* back = nullptr;
    HRESULT hr = swapChain->GetBuffer(0, __uuidof(ID3D11Texture2D), reinterpret_cast<void**>(&back));
    if (FAILED(hr) || !back) return;

    D3D11_TEXTURE2D_DESC bd = {};
    back->GetDesc(&bd);
    ID3D11RenderTargetView* rtv = nullptr;
    const DXGI_FORMAT viewFormat = RtvFormatFor(bd.Format);
    if (viewFormat != DXGI_FORMAT_UNKNOWN) {
        D3D11_RENDER_TARGET_VIEW_DESC vd = {};
        vd.Format        = viewFormat;
        vd.ViewDimension = (bd.SampleDesc.Count > 1) ? D3D11_RTV_DIMENSION_TEXTURE2DMS : D3D11_RTV_DIMENSION_TEXTURE2D;
        hr = s_Gfx.dev->CreateRenderTargetView(back, &vd, &rtv);
    } else {
        hr = s_Gfx.dev->CreateRenderTargetView(back, nullptr, &rtv);
    }
    if (FAILED(hr) || !rtv || !bd.Width || !bd.Height) {
        SafeRelease(rtv);
        SafeRelease(back);
        return;
    }
    if (!s_FirstDrawLogged.exchange(true)) {
        LogNetcode("[GrabPic] Drawing on the %ux%u back buffer (DXGI format %u).", bd.Width, bd.Height, static_cast<unsigned>(bd.Format));
    }

    ID3D11DeviceContext* c = s_Gfx.ctx;
    BackupState(c, s_Saved);

    D3D11_VIEWPORT vp = {};
    vp.Width    = static_cast<float>(bd.Width);
    vp.Height   = static_cast<float>(bd.Height);
    vp.MaxDepth = 1.0f;
    c->RSSetViewports(1, &vp);
    c->RSSetState(s_Gfx.rs);
    const float blendFactor[4] = { 0.0f, 0.0f, 0.0f, 0.0f };
    c->OMSetBlendState(s_Gfx.blend, blendFactor, 0xFFFFFFFFu);
    c->OMSetDepthStencilState(s_Gfx.dss, 0);
    c->OMSetRenderTargets(1, &rtv, nullptr);
    c->IASetInputLayout(nullptr);
    c->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLESTRIP);
    c->VSSetShader(s_Gfx.vs, nullptr, 0);
    c->PSSetShader(s_Gfx.ps, nullptr, 0);
    c->GSSetShader(nullptr, nullptr, 0);
    c->HSSetShader(nullptr, nullptr, 0);
    c->DSSetShader(nullptr, nullptr, 0);
    c->VSSetConstantBuffers(0, 1, &s_Gfx.cb);
    c->PSSetConstantBuffers(0, 1, &s_Gfx.cb);
    c->PSSetSamplers(0, 1, &s_Gfx.smp);

    if (pictureAlpha > 0.001f && s_Gfx.srv) {
        c->PSSetShaderResources(0, 1, &s_Gfx.srv);
        // Background (black, hides the fight behind letterbox bars).
        const float full[4] = { -1.0f, -1.0f, 1.0f, 1.0f };
        if (s_Settings.background > 0.0f) {
            DrawQuad(c, full, 0.0f, 0.0f, 0.0f, pictureAlpha * s_Settings.background, false);
        }
        float rect[4] = { -1.0f, -1.0f, 1.0f, 1.0f };
        if (s_Settings.fit != Fit::Stretch) {
            const double sw = bd.Width;
            const double sh = bd.Height;
            const double kx = sw / s_Picture.w;
            const double ky = sh / s_Picture.h;
            const double k  = (s_Settings.fit == Fit::Cover) ? (kx > ky ? kx : ky) : (kx < ky ? kx : ky);
            const float  hw = static_cast<float>(s_Picture.w * k / sw);
            const float  hh = static_cast<float>(s_Picture.h * k / sh);
            rect[0] = -hw;
            rect[1] = -hh;
            rect[2] = hw;
            rect[3] = hh;
        }
        DrawQuad(c, rect, 1.0f, 1.0f, 1.0f, pictureAlpha, true);
    }

    if (toastAlpha > 0.001f && s_Gfx.toastSrv) {
        // Top centre; the panel is made for 1080p and scaled with the screen height.
        c->PSSetShaderResources(0, 1, &s_Gfx.toastSrv);
        const double scale = bd.Height / 1080.0;
        const double wNdc  = s_Gfx.toastW * scale * 2.0 / bd.Width;
        const double hNdc  = s_Gfx.toastH * scale * 2.0 / bd.Height;
        const double top   = 1.0 - 2.0 * (0.06 * bd.Height) / bd.Height;
        const float  rect[4] = { static_cast<float>(-wNdc / 2), static_cast<float>(top - hNdc), static_cast<float>(wNdc / 2),
                                 static_cast<float>(top) };
        DrawQuad(c, rect, 1.0f, 1.0f, 1.0f, toastAlpha, true);
    }

    RestoreState(c, s_Saved);
    SafeRelease(rtv);
    SafeRelease(back);
}

bool ReadNuccSwapChain(void* pNucc, ID3D11Device** dev, IDXGISwapChain** sc) noexcept {
    void* d = nullptr;
    void* s = nullptr;
    if (!SafeReadPtr(pNucc, kNucc_Device, &d) || !SafeReadPtr(pNucc, kNucc_SwapChain, &s) || !d || !s) return false;
    *dev = static_cast<ID3D11Device*>(d);
    *sc  = static_cast<IDXGISwapChain*>(s);
    return true;
}

// ---- settings file --------------------------------------------------------------------------------------------
uint32_t IniUInt(const std::wstring& ini, const wchar_t* key, uint32_t def, uint32_t maxValue) {
    const UINT v = GetPrivateProfileIntW(L"Grab", key, static_cast<INT>(def), ini.c_str());
    return (v > maxValue) ? maxValue : v;
}

std::string IniString(const std::wstring& ini, const wchar_t* key, const wchar_t* def) {
    wchar_t buf[512] = {};
    GetPrivateProfileStringW(L"Grab", key, def, buf, 512, ini.c_str());
    std::string out;
    for (const wchar_t* p = buf; *p; ++p) {
        if (*p == L';' || *p == L'#') break; // inline comment
        if (*p < 128) out.push_back(static_cast<char>(*p));
    }
    while (!out.empty() && (out.back() == ' ' || out.back() == '\t')) out.pop_back();
    return ToLowerAscii(out);
}

void LoadSettings(const std::wstring& ini) {
    Settings s;
    const std::string chars = IniString(ini, L"Characters", L"2ssk");
    std::string cur;
    for (char c : chars + ",") {
        if (c == ',' || c == ' ' || c == '\t') {
            if (cur == "*" || cur == "all") {
                s.chars.clear();
                s.chars.push_back("*");
            } else if (!cur.empty() && !(s.chars.size() == 1 && s.chars[0] == "*")) {
                s.chars.push_back(cur);
            }
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    if (s.chars.size() == 1 && s.chars[0] == "*") s.chars.clear();

    s.showMs      = IniUInt(ini, L"ShowMs", s.showMs, 20000);
    s.minShowMs   = IniUInt(ini, L"MinShowMs", s.minShowMs, 20000);
    s.fadeInMs    = IniUInt(ini, L"FadeInMs", s.fadeInMs, 5000);
    s.fadeOutMs   = IniUInt(ini, L"FadeOutMs", s.fadeOutMs, 5000);
    s.endWithGrab = IniUInt(ini, L"EndWithGrab", 1, 1) != 0;
    s.onAttempt   = IniUInt(ini, L"OnAttempt", 0, 1) != 0;
    s.diag        = IniUInt(ini, L"Diag", 1, 1) != 0;
    s.background  = static_cast<float>(IniUInt(ini, L"BackgroundOpacity", 100, 100)) / 100.0f;

    const std::string when = IniString(ini, L"When", L"hit");
    s.when = (when == "end") ? When::End : When::Hit;
    const std::string fit = IniString(ini, L"Fit", L"contain");
    s.fit = (fit == "cover") ? Fit::Cover : (fit == "stretch" ? Fit::Stretch : Fit::Contain);
    s_Settings = std::move(s);
}

// ---- diagnostics ------------------------------------------------------------------------------------------------
void DiagLine(void* ch, int32_t team, int32_t req, int32_t curBefore, int32_t force, int32_t rc, const char* tag) noexcept {
    if (!s_Settings.diag || s_DiagLines >= kMaxDiagLines) return;
    ++s_DiagLines;
    char code[24];
    char from[48];
    char to[48];
    CharaCodeOf(ch, code, sizeof(code));
    ActionNameOf(curBefore, from, sizeof(from));
    ActionNameOf(req, to, sizeof(to));
    LogNetcode("[GrabDiag] L%d %s: %s(0x%X) -> %s(0x%X) force=%d rc=%d%s%s", team, code, from, curBefore, to, req, force, rc,
               tag ? "  " : "", tag ? tag : "");
    if (s_DiagLines == kMaxDiagLines) {
        LogNetcode("[GrabDiag] %u lines written, no more [GrabDiag] lines in this session.", kMaxDiagLines);
    }
}

} // namespace

bool GrabOverlayActive() noexcept {
    return s_Enabled;
}

// Cheap pre-filter for the ChangeAction hook (called for every action request of every player).
bool GrabOverlayWants(int32_t req, int32_t curBefore) noexcept {
    if (!s_Enabled) return false;
    if (req == kAct_ThrowBegin || req == kAct_DirectionAtk || req == kAct_DirectionDmg || req == kAct_DmgRestraint) return true;
    if (curBefore == kAct_ThrowBegin || curBefore == kAct_DirectionAtk || curBefore == kAct_DirectionDmg) return true;
    const int64_t until = s_DiagUntilQpc.load(std::memory_order_relaxed);
    return until != 0 && QpcNow() < until;
}

void GrabOverlayOnChangeAction(void* ch, int32_t team, int32_t req, int32_t curBefore, int32_t force, int32_t rc) noexcept {
    if (!s_Enabled || team < 0 || team > 1 || !ch) return;

    const bool attempt  = (req == kAct_ThrowBegin) && rc != 0;
    const bool hit      = (curBefore == kAct_ThrowBegin && req == kAct_DirectionAtk) && rc != 0;
    const bool relevant = attempt || hit || req == kAct_DirectionAtk || req == kAct_DirectionDmg || req == kAct_DmgRestraint ||
                          curBefore == kAct_ThrowBegin || curBefore == kAct_DirectionAtk || curBefore == kAct_DirectionDmg;

    bool show       = false;
    bool endPicture = false;
    const char* why = nullptr;
    char code[24]   = {};

    AcquireSRWLockExclusive(&s_GrabLock);
    const int64_t now     = QpcNow();
    const int64_t diagEnd = s_DiagUntilQpc.load(std::memory_order_relaxed);
    const bool    inDiag  = diagEnd != 0 && now < diagEnd;
    TeamGrab&     g       = s_Grab[team];
    const bool    leaving = g.inGrab && g.ch == ch && curBefore == kAct_DirectionAtk && req != kAct_DirectionAtk && rc != 0;

    if (attempt) s_DiagUntilQpc.store(now + MsToQpc(3000), std::memory_order_relaxed); // log every leader action for 3 s
    if (relevant || inDiag) {
        DiagLine(ch, team, req, curBefore, force, rc, hit ? "<- GRAB CONNECTED" : (leaving ? "<- grab sequence ends" : nullptr));
    }

    if (hit) {
        CharaCodeOf(ch, code, sizeof(code));
        g.ch      = ch;
        g.inGrab  = true;
        g.matched = CharacterSelected(code);
        if (g.matched && s_Settings.when == When::Hit) {
            show = true;
            why  = "grab connected";
        }
    } else if (attempt && s_Settings.onAttempt && s_Settings.when == When::Hit) {
        CharaCodeOf(ch, code, sizeof(code));
        if (CharacterSelected(code)) {
            show = true;
            why  = "grab attempt";
        }
    }
    if (leaving) {
        g.inGrab = false;
        if (g.matched) {
            if (s_Settings.when == When::End) {
                CharaCodeOf(ch, code, sizeof(code));
                show = true;
                why  = "grab sequence ended";
            } else if (s_Settings.endWithGrab) {
                endPicture = true;
            }
        }
    }
    ReleaseSRWLockExclusive(&s_GrabLock);

    if (show) {
        char what[96];
        std::snprintf(what, sizeof(what), "L%d %s: %s", team, code[0] ? code : "?", why);
        ShowPicture(what);
    } else if (endPicture) {
        RequestPictureEnd();
    }
}

void GrabOverlayOnPresent(void* pNuccD3D11) noexcept {
    // Grab picture
    float pictureAlpha = 0.0f;
    const int64_t start = s_Enabled ? s_ShowStartQpc.load(std::memory_order_acquire) : 0;
    if (start != 0 && s_PictureState.load(std::memory_order_acquire) == 2) {
        bool done = false;
        ComputeAlpha(QpcNow(), start, s_EndRequestQpc.load(std::memory_order_acquire), &pictureAlpha, &done);
        if (done) {
            int64_t expected = start;
            s_ShowStartQpc.compare_exchange_strong(expected, 0);
            pictureAlpha = 0.0f;
        }
    }
    // Toast
    float toastAlpha = 0.0f;
    int64_t toastStart = s_ToastStartQpc.load(std::memory_order_acquire);
    if (toastStart == -1) { // shown from the first presented frame after ShowModToast
        const int64_t now = QpcNow();
        if (s_ToastStartQpc.compare_exchange_strong(toastStart, now)) toastStart = now;
    }
    if (toastStart > 0) {
        bool done = false;
        toastAlpha = ToastAlpha(QpcNow(), toastStart, &done);
        if (done) {
            int64_t expected = toastStart;
            s_ToastStartQpc.compare_exchange_strong(expected, 0);
            toastAlpha = 0.0f;
        }
    }
    if (pictureAlpha <= 0.001f && toastAlpha <= 0.001f) return;

    ID3D11Device*   dev = nullptr;
    IDXGISwapChain* sc  = nullptr;
    if (!ReadNuccSwapChain(pNuccD3D11, &dev, &sc)) return;
    if (!EnsureGfxCore(dev)) return;
    if (pictureAlpha > 0.001f && !EnsurePictureTexture()) pictureAlpha = 0.0f;
    if (toastAlpha > 0.001f) UpdateToastTexture();
    DrawOverlays(sc, pictureAlpha, toastAlpha);
}

// Text panel shown at the top of the screen for showMs (any thread; text is drawn here with GDI).
void ShowModToast(const wchar_t* text, uint32_t showMs) noexcept {
    if (!text || !*text) return;
    HDC dc = CreateCompatibleDC(nullptr);
    if (!dc) return;
    HFONT font = CreateFontW(-30, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             ANTIALIASED_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
    HGDIOBJ oldFont = SelectObject(dc, font);
    RECT measure = { 0, 0, 1300, 0 };
    DrawTextW(dc, text, -1, &measure, DT_CALCRECT | DT_WORDBREAK | DT_CENTER | DT_NOPREFIX);
    constexpr int kPadX = 30;
    constexpr int kPadY = 16;
    constexpr int kBar  = 8; // orange stripe on the left
    const int w = measure.right + 2 * kPadX + kBar;
    const int h = measure.bottom + 2 * kPadY;

    BITMAPINFO bi = {};
    bi.bmiHeader.biSize        = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth       = w;
    bi.bmiHeader.biHeight      = -h; // top-down
    bi.bmiHeader.biPlanes      = 1;
    bi.bmiHeader.biBitCount    = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void*   bits = nullptr;
    HBITMAP bmp  = (w > 0 && h > 0) ? CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, nullptr, 0) : nullptr;
    if (bmp && bits) {
        HGDIOBJ oldBmp = SelectObject(dc, bmp);
        std::memset(bits, 0, static_cast<size_t>(w) * h * 4);
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, RGB(255, 255, 255));
        RECT tr = { kBar + kPadX, kPadY, w - kPadX, h - kPadY };
        DrawTextW(dc, text, -1, &tr, DT_WORDBREAK | DT_CENTER | DT_NOPREFIX);
        GdiFlush();

        ToastPixels px;
        px.bgra.reset(new (std::nothrow) uint8_t[static_cast<size_t>(w) * h * 4]);
        if (px.bgra) {
            px.w = static_cast<uint32_t>(w);
            px.h = static_cast<uint32_t>(h);
            const uint8_t* src = static_cast<const uint8_t*>(bits);
            uint8_t*       dst = px.bgra.get();
            for (int y = 0; y < h; ++y) {
                for (int x = 0; x < w; ++x) {
                    const size_t i  = (static_cast<size_t>(y) * w + x) * 4;
                    const int    cv = (src[i] > src[i + 1] ? (src[i] > src[i + 2] ? src[i] : src[i + 2]) : (src[i + 1] > src[i + 2] ? src[i + 1] : src[i + 2]));
                    const bool   bar = x < kBar;
                    const int    bgB = bar ? 0x20 : 22, bgG = bar ? 0x80 : 22, bgR = bar ? 0xFF : 26, bgA = bar ? 255 : 220;
                    dst[i + 0] = static_cast<uint8_t>(bgB + (255 - bgB) * cv / 255);
                    dst[i + 1] = static_cast<uint8_t>(bgG + (255 - bgG) * cv / 255);
                    dst[i + 2] = static_cast<uint8_t>(bgR + (255 - bgR) * cv / 255);
                    dst[i + 3] = static_cast<uint8_t>(bgA + (255 - bgA) * cv / 255);
                }
            }
            AcquireSRWLockExclusive(&s_ToastLock);
            s_ToastPending = std::move(px);
            ReleaseSRWLockExclusive(&s_ToastLock);
            s_ToastNew.store(true, std::memory_order_release);
            s_ToastShowMs.store(showMs < 2000 ? 2000 : showMs);
            s_ToastStartQpc.store(-1, std::memory_order_release); // the clock starts at the next presented frame
        }
        SelectObject(dc, oldBmp);
        DeleteObject(bmp);
    }
    SelectObject(dc, oldFont);
    if (font) DeleteObject(font);
    DeleteDC(dc);
}

void InstallGrabOverlay(bool haveActionHook, bool havePresentHook) noexcept {
    wchar_t exePath[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    std::wstring dir = exePath;
    const size_t slash = dir.find_last_of(L"\\/");
    dir = ((slash != std::wstring::npos) ? dir.substr(0, slash) : L".") + L"\\mod_overlay";

    static const wchar_t* const kNames[] = { L"grab.png", L"grab.jpg", L"grab.jpeg", L"grab.bmp" };
    for (const wchar_t* n : kNames) {
        const std::wstring p = dir + L"\\" + n;
        const DWORD attr = GetFileAttributesW(p.c_str());
        if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
            s_PicturePath = p;
            s_PictureName = n;
            break;
        }
    }
    if (s_PicturePath.empty()) {
        LogNetcode("[GrabPic] OFF (no mod_overlay\\grab.png next to NSUNSC.exe).");
        return;
    }
    if (!haveActionHook || !havePresentHook) {
        LogNetcode("[GrabPic] OFF: needs the %s hook, which is not active (check netcode_config.ini).",
                   !haveActionHook ? "ccPlayer::ChangeAction (NetcodeOverhaul=1)" : "nuccD3D11Device::Present (LowLatencyD3D11=1)");
        return;
    }

    LoadSettings(dir + L"\\grab.ini");
    std::string chars;
    for (const auto& c : s_Settings.chars) {
        if (!chars.empty()) chars += ",";
        chars += c;
    }
    LogNetcode("[GrabPic] ON: mod_overlay\\%ls | characters: %s | when: %s | show %u ms (min %u, fade %u/%u) | end with grab: %s | fit: %s | diag: %s",
               s_PictureName.c_str(), chars.empty() ? "all" : chars.c_str(),
               s_Settings.when == When::End ? "after the grab" : (s_Settings.onAttempt ? "grab attempt or hit" : "grab connects"),
               s_Settings.showMs, s_Settings.minShowMs, s_Settings.fadeInMs, s_Settings.fadeOutMs, s_Settings.endWithGrab ? "yes" : "no",
               s_Settings.fit == Fit::Cover ? "cover" : (s_Settings.fit == Fit::Stretch ? "stretch" : "contain"), s_Settings.diag ? "on" : "off");

    s_Enabled = true;
    s_PictureState.store(1, std::memory_order_release);
    HANDLE h = CreateThread(nullptr, 0, PictureLoaderThread, nullptr, 0, nullptr);
    if (h) {
        CloseHandle(h);
    } else {
        s_PictureState.store(3, std::memory_order_release);
        LogNetcode("[GrabPic] Could not start the picture loader thread -> picture OFF.");
    }
}

} // namespace StormInternal

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <windowsx.h>
#include <dwmapi.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <commdlg.h>
#include <string>
#include <vector>
#include <unordered_set>
#include <unordered_map>
#include <thread>
#include <mutex>
#include <atomic>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <cstdio>
#include <cstdint>

#pragma comment(lib, "dwmapi.lib")

// ---------------- theme ----------------
static const COLORREF C_BG      = RGB(24, 24, 28);
static const COLORREF C_PANEL   = RGB(32, 32, 38);
static const COLORREF C_ROW1    = RGB(30, 30, 35);
static const COLORREF C_ROW2    = RGB(35, 35, 41);
static const COLORREF C_TEXT    = RGB(226, 226, 232);
static const COLORREF C_DIM     = RGB(138, 138, 150);
static const COLORREF C_ACCENT  = RGB(124, 92, 255);
static const COLORREF C_ACCENT2 = RGB(86, 190, 255);
static const COLORREF C_BORDER  = RGB(48, 48, 56);

struct Msg {
    std::wstring time;
    std::wstring sender;
    std::wstring text;
    std::wstring uuid;
    uint64_t addr = 0;
};

// ---------------- memory scanner ----------------
struct Chunk { uint64_t base; uint32_t size; };

class Scanner {
public:
    HANDLE h = nullptr;
    bool Open(DWORD pid) {
        h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        return h != nullptr;
    }
    bool IsOpen() const { return h != nullptr; }
    ~Scanner() { if (h) CloseHandle(h); }

    static int FindPat(const uint8_t* b, int n, const char* pat, int patLen, int from) {
        if (from < 0) from = 0;
        int last = n - patLen;
        for (int i = from; i <= last; i++) {
            if (b[i] != (uint8_t)pat[0]) continue;
            int k = 1;
            while (k < patLen && b[i + k] == (uint8_t)pat[k]) k++;
            if (k == patLen) return i;
        }
        return -1;
    }

    static std::wstring Utf8ToW(const uint8_t* p, int n) {
        if (n <= 0) return L"";
        int wl = MultiByteToWideChar(CP_UTF8, 0, (const char*)p, n, nullptr, 0);
        if (wl <= 0) return L"";
        std::wstring w(wl, L'\0');
        MultiByteToWideChar(CP_UTF8, 0, (const char*)p, n, &w[0], wl);
        return w;
    }

    static std::wstring ReadStr(const uint8_t* b, int n, int st, int* end) {
        *end = st;
        int j = st;
        while (j < n) {
            uint8_t c = b[j];
            if (c == 0x22) { *end = j; break; }
            if (c == 0) { *end = j; break; }
            if (c >= 0xE0 && c <= 0xEF && j + 2 < n &&
                (b[j+1] & 0xC0) == 0x80 && (b[j+2] & 0xC0) == 0x80) { j += 3; continue; }
            if (c >= 0x20 && c <= 0x7E) { j++; continue; }
            *end = j; break;
        }
        if (*end <= st) return L"";
        return Utf8ToW(b + st, *end - st);
    }

    static std::wstring NearUuid(const uint8_t* b, int n, int p) {
        int lo = std::max(0, p - 120);
        for (int i = p - 36; i >= lo; i--) {
            if (i + 36 > n) continue;
            bool ok = true;
            for (int k = 0; k < 36; k++) {
                char c = (char)b[i + k];
                if (k == 8 || k == 13 || k == 18 || k == 23) { if (c != '-') { ok = false; break; } }
                else {
                    bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                    if (!hex) { ok = false; break; }
                }
            }
            if (ok) {
                std::string s((const char*)b + i, 36);
                return Utf8ToW((const uint8_t*)s.data(), 36);
            }
        }
        return L"";
    }

    static void ScanBuf(const uint8_t* b, int n, uint64_t baseAddr, std::vector<Msg>& out) {
        ScanBufEx(b, n, baseAddr, out, nullptr);
    }

    static void ScanBufEx(const uint8_t* b, int n, uint64_t baseAddr, std::vector<Msg>& out, std::vector<uint64_t>* hotOut) {
        static const char* PAT_MSG = "\"msg\":\"";
        static const char* PAT_SENDER = "\"sender_id\":\"";
        static const char* PAT_CH = "\"ch\":\"";
        int msgLen = (int)strlen(PAT_MSG);
        int sndLen = (int)strlen(PAT_SENDER);
        int chLen = (int)strlen(PAT_CH);

        int i = 0;
        while (i + msgLen < n) {
            int p = FindPat(b, n, PAT_MSG, msgLen, i);
            if (p < 0) break;
            int endMsg = p;
            std::wstring msg = ReadStr(b, n, p + msgLen, &endMsg);
            if (!msg.empty() && msg.size() < 400) {
                Msg m;
                m.text = msg;
                m.addr = baseAddr + (uint64_t)p;
                std::wstring sid;
                int sp = FindPat(b, p, PAT_SENDER, sndLen, std::max(0, p - 400));
                if (sp >= 0) {
                    int mid = sp + sndLen;
                    bool sameObj = (FindPat(b, p, PAT_MSG, msgLen, mid) < 0) &&
                                   (FindPat(b, p, PAT_CH, chLen, mid) < 0);
                    if (sameObj) { int se; sid = ReadStr(b, n, mid, &se); }
                }
                if (sid.size() != 36) {
                    std::wstring nu = NearUuid(b, n, p);
                    if (nu.size() == 36) sid = nu;
                }
                m.sender = sid;
                out.push_back(m);
                if (hotOut) {
                    uint64_t pg = PageOf(m.addr);
                    hotOut->push_back(pg);
                    if (pg >= 0x1000) hotOut->push_back(pg - 0x1000);
                    hotOut->push_back(pg + 0x1000);
                }
            }
            i = (endMsg > p) ? endMsg + 1 : p + 1;
        }
    }

    void ScanHot(const std::vector<uint64_t>& hot, std::vector<Msg>& out) {
        std::vector<uint8_t> buf;
        for (uint64_t pg : hot) {
            buf.resize(8192);
            SIZE_T got = 0;
            if (!ReadProcessMemory(h, (LPCVOID)pg, buf.data(), 8192, &got)) continue;
            if (got < 64) continue;
            ScanBuf(buf.data(), (int)got, pg, out);
        }
    }

    static uint64_t PageOf(uint64_t a) { return a & ~0xFFFULL; }

    void ScanAll(std::vector<Msg>& out, int threads, std::vector<uint64_t>* hotOut = nullptr) {
        std::vector<Chunk> chunks;
        MEMORY_BASIC_INFORMATION mbi;
        uint64_t addr = 0x10000;
        const uint64_t LIM = 0x7FFFFFFFFFFFULL;
        const uint32_t CH = 1u << 21;
        while (addr < LIM) {
            if (VirtualQueryEx(h, (LPCVOID)addr, &mbi, sizeof(mbi)) == 0) break;
            uint64_t b = (uint64_t)mbi.BaseAddress;
            uint64_t sz = (uint64_t)mbi.RegionSize;
            if (sz == 0) { addr = b + 0x1000; continue; }
            DWORD pr = mbi.Protect;
            bool rd = (pr & PAGE_READONLY) || (pr & PAGE_READWRITE) ||
                      (pr & PAGE_EXECUTE_READ) || (pr & PAGE_EXECUTE_READWRITE);
            if (mbi.State == MEM_COMMIT && rd && mbi.Type == MEM_PRIVATE) {
                for (uint64_t off = 0; off < sz; off += CH) {
                    uint32_t csz = (uint32_t)std::min<uint64_t>(CH, sz - off);
                    if (csz >= 64) chunks.push_back({ b + off, csz });
                }
            }
            addr = b + sz;
        }

        std::mutex resMtx;
        std::mutex hotMtx;
        std::vector<uint64_t> hotAll;
        std::vector<std::thread> ts;
        int per = (int)((chunks.size() + threads - 1) / threads);
        for (int t = 0; t < threads; t++) {
            int s = t * per;
            int e = std::min<int>((int)chunks.size(), s + per);
            if (s >= e) break;
            ts.emplace_back([&, s, e]() {
                std::vector<Msg> local;
                std::vector<uint64_t> hotLocal;
                std::vector<uint8_t> buf;
                for (int j = s; j < e; j++) {
                    buf.resize(chunks[j].size);
                    SIZE_T got = 0;
                    if (!ReadProcessMemory(h, (LPCVOID)chunks[j].base, buf.data(), buf.size(), &got)) continue;
                    if (got < 64) continue;
                    ScanBufEx(buf.data(), (int)got, chunks[j].base, local, &hotLocal);
                }
                if (!local.empty() || !hotLocal.empty()) {
                    std::lock_guard<std::mutex> lk(resMtx);
                    out.insert(out.end(), local.begin(), local.end());
                    std::lock_guard<std::mutex> lk2(hotMtx);
                    hotAll.insert(hotAll.end(), hotLocal.begin(), hotLocal.end());
                }
            });
        }
        for (auto& t : ts) t.join();
        if (hotOut) {
            std::sort(hotAll.begin(), hotAll.end());
            hotAll.erase(std::unique(hotAll.begin(), hotAll.end()), hotAll.end());
            if (hotAll.size() > 4000) hotAll.resize(4000);
            *hotOut = hotAll;
        }
    }
};

// ---------------- app state ----------------
static HINSTANCE g_hInst;
static HWND g_hwnd;
static HFONT g_fTitle, g_fBody, g_fSmall, g_fEmoji;
static std::vector<Msg> g_msgs;
static std::unordered_set<std::wstring> g_seen;
static std::mutex g_mtx;
static std::atomic<bool> g_scanning(false);
static std::atomic<bool> g_autoStop(true);
static int g_scrollY = 0;
static int g_maxScroll = 0;
static int g_lastMs = 0;
static int g_total = 0;
static std::wstring g_status = L"就绪";
static std::unordered_map<std::wstring, std::wstring> g_nameMap;
static std::vector<std::wstring> g_knownSenders;
static std::mutex g_knownMtx;
static std::wstring g_selfUuid;

static void RememberSender(const std::wstring& uuid) {
    if (uuid.size() < 8) return;
    std::wstring key = uuid.substr(0, 8);
    for (auto& c : key) c = (wchar_t)towlower(c);
    std::lock_guard<std::mutex> lk(g_knownMtx);
    for (auto& k : g_knownSenders) if (k == key) return;
    g_knownSenders.push_back(key);
}
static std::wstring g_root;
static DWORD g_pid = 0;
static Scanner g_scanner;
static std::vector<Msg> g_pending;
static std::mutex g_pendMtx;
static std::vector<uint64_t> g_hot;
static std::mutex g_hotMtx;
static std::atomic<bool> g_fullScanning(false);

static const int TITLE_H = 0;
static const int STATUS_H = 26;
static const int FOOTER_H = 50;
static const int ROW_H = 28;
static const int COL_TIME = 62;
static const int COL_SENDER = 96;

static std::wstring ExeDir() {
    wchar_t buf[MAX_PATH];
    GetModuleFileNameW(nullptr, buf, MAX_PATH);
    std::wstring s(buf);
    size_t p = s.find_last_of(L"\\/");
    return (p == std::wstring::npos) ? L"." : s.substr(0, p);
}

static std::wstring Utf8FileToW(const std::wstring& path) {
    FILE* fp = _wfopen(path.c_str(), L"rb");
    if (!fp) return L"";
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    std::string s;
    if (sz > 0) { s.resize(sz); fread(&s[0], 1, sz, fp); }
    fclose(fp);
    if (s.size() >= 3 && (uint8_t)s[0] == 0xEF && (uint8_t)s[1] == 0xBB && (uint8_t)s[2] == 0xBF) s = s.substr(3);
    int wl = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(wl, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], wl);
    return w;
}

static void LoadMap() {
    g_nameMap.clear();
    std::wstring content = Utf8FileToW(g_root + L"\\senders.txt");
    std::wstringstream ss(content);
    std::wstring line;
    while (std::getline(ss, line)) {
        while (!line.empty() && (line.back() == L'\r' || line.back() == L' ')) line.pop_back();
        if (line.empty() || line[0] == L'#') continue;
        size_t eq = line.find(L'=');
        if (eq == std::wstring::npos) continue;
        std::wstring k = line.substr(0, eq);
        std::wstring v = line.substr(eq + 1);
        while (!k.empty() && (k.back() == L' ')) k.pop_back();
        while (!v.empty() && (v.front() == L' ')) v.erase(v.begin());
        if (!k.empty()) {
            g_nameMap[k] = v;
            bool found = false;
            for (auto& ks : g_knownSenders) if (ks == k) { found = true; break; }
            if (!found) g_knownSenders.push_back(k);
        }
    }
}

static void AppendChat(const Msg& m) {
    std::wstring line = L"[" + m.time + L"] " + m.sender + L" | " + m.text + L"\r\n";
    int n = WideCharToMultiByte(CP_UTF8, 0, line.c_str(), (int)line.size(), nullptr, 0, nullptr, nullptr);
    std::string u(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, line.c_str(), (int)line.size(), &u[0], n, nullptr, nullptr);
    FILE* fp = _wfopen((g_root + L"\\chat.txt").c_str(), L"ab");
    if (fp) { fwrite(u.data(), 1, u.size(), fp); fclose(fp); }
}

static void LoadHistory() {
    FILE* fp = _wfopen((g_root + L"\\chat.txt").c_str(), L"rb");
    if (!fp) return;
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    std::string raw;
    if (sz > 0) { raw.resize(sz); fread(&raw[0], 1, sz, fp); }
    fclose(fp);
    if (raw.size() >= 3 && (uint8_t)raw[0] == 0xEF && (uint8_t)raw[1] == 0xBB && (uint8_t)raw[2] == 0xBF)
        raw = raw.substr(3);
    if (raw.empty()) return;

    int wl = MultiByteToWideChar(CP_UTF8, 0, raw.c_str(), (int)raw.size(), nullptr, 0);
    std::wstring w(wl, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, raw.c_str(), (int)raw.size(), &w[0], wl);

    std::wstringstream ss(w);
    std::wstring line;
    while (std::getline(ss, line)) {
        if (!line.empty() && line.back() == L'\r') line.pop_back();
        if (line.size() < 12) continue;
        if (line[0] != L'[') continue;
        size_t rb = line.find(L']');
        if (rb == std::wstring::npos) continue;
        size_t bar = line.find(L" | ", rb);
        if (bar == std::wstring::npos) continue;
        Msg m;
        m.time = line.substr(1, rb - 1);
        m.sender = line.substr(rb + 2, bar - rb - 2);
        m.text = line.substr(bar + 3);
        for (auto& kv : g_nameMap) {
            if (kv.second == m.sender) { m.uuid = kv.first; break; }
        }
        if (m.text.empty()) continue;
        if (g_seen.count(m.text)) continue;
        g_msgs.push_back(m);
        g_seen.insert(m.text);
    }
    g_total = (int)g_msgs.size();
    g_status = L"已载入历史 " + std::to_wstring(g_total) + L" 条";
    g_scrollY = 999999;
}


// ---------------- self account detection ----------------
static std::wstring GetProcessPath(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return L"";
    wchar_t buf[MAX_PATH] = { 0 };
    DWORD sz = MAX_PATH;
    BOOL ok = QueryFullProcessImageNameW(h, 0, buf, &sz);
    CloseHandle(h);
    return ok ? std::wstring(buf) : L"";
}

static std::wstring ExtractUuidAfter(const std::wstring& text, const std::wstring& marker) {
    size_t pos = text.find(marker);
    if (pos == std::wstring::npos) return L"";
    size_t i = pos + marker.size();
    // skip separators / whitespace / null-ish chars
    while (i < text.size() && (text[i] == L' ' || text[i] == L'\t' || text[i] == L'\r' ||
                               text[i] == L'\n' || text[i] == L'=' || text[i] == L':' ||
                               text[i] == L'"' || text[i] == 0)) i++;
    if (i + 36 > text.size()) return L"";
    std::wstring cand = text.substr(i, 36);
    for (int k = 0; k < 36; k++) {
        wchar_t c = cand[k];
        if (k == 8 || k == 13 || k == 18 || k == 23) {
            if (c != L'-') return L"";
        } else {
            bool hex = (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F');
            if (!hex) return L"";
        }
    }
    return cand;
}

static std::wstring ReadSelfUuidFromPrefs(const std::wstring& exePath) {
    size_t p = exePath.find_last_of(L"\\/");
    if (p == std::wstring::npos) return L"";
    std::wstring dir = exePath.substr(0, p);
    std::wstring pref = dir + L"\\data\\ThatGameCompany\\com.netease.sky\\preferences.sav";

    FILE* fp = _wfopen(pref.c_str(), L"rb");
    if (!fp) return L"";
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    std::string raw;
    if (sz > 0) { raw.resize(sz); fread(&raw[0], 1, sz, fp); }
    fclose(fp);
    if (raw.empty()) return L"";

    int wl = MultiByteToWideChar(CP_UTF8, 0, raw.c_str(), (int)raw.size(), nullptr, 0);
    std::wstring w(wl, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, raw.c_str(), (int)raw.size(), &w[0], wl);

    std::wstring id = ExtractUuidAfter(w, L"user_id_preference");
    if (!id.empty()) return id;

    // fallback: any uuid-shaped token inside the file
    for (size_t i = 0; i + 36 <= w.size(); i++) {
        std::wstring cand = w.substr(i, 36);
        bool ok = true;
        for (int k = 0; k < 36; k++) {
            wchar_t c = cand[k];
            if (k == 8 || k == 13 || k == 18 || k == 23) { if (c != L'-') { ok = false; break; } }
            else {
                bool hex = (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F');
                if (!hex) { ok = false; break; }
            }
        }
        if (ok) return cand;
    }
    return L"";
}

static std::wstring LowerKey(const std::wstring& s) {
    std::wstring k = s;
    if (k.size() >= 8) k = k.substr(0, 8);
    for (auto& c : k) c = (wchar_t)towlower(c);
    return k;
}

static std::wstring DisplaySender(const std::wstring& sid) {
    if (sid.empty()) return L"?";
    if (!g_selfUuid.empty() && LowerKey(sid) == LowerKey(g_selfUuid)) return L"自己";
    std::wstring key = LowerKey(sid);
    auto it = g_nameMap.find(key);
    if (it != g_nameMap.end()) return it->second;
    return sid;
}

static void LogDbg(const wchar_t* s) {
    FILE* fp = _wfopen((g_root + L"\\debug.log").c_str(), L"ab");
    if (!fp) return;
    char buf[512];
    int n = WideCharToMultiByte(CP_UTF8, 0, s, -1, buf, 511, nullptr, nullptr);
    if (n > 1) fwrite(buf, 1, n - 1, fp);
    fwrite("\n", 1, 1, fp);
    fclose(fp);
}

static void DoScanThread() {
    LogDbg(L"scan: begin");
    std::vector<Msg> raw;
    std::vector<uint64_t> hot;
    g_scanner.ScanAll(raw, 8, &hot);
    {
        wchar_t b[128];
        swprintf(b, 128, L"scan: raw=%d hot=%d", (int)raw.size(), (int)hot.size());
        LogDbg(b);
    }
    {
        std::lock_guard<std::mutex> lk(g_hotMtx);
        g_hot.swap(hot);
    }

    std::wstring now = L"";
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t tb[16];
    swprintf(tb, 16, L"%02d:%02d:%02d", st.wHour, st.wMinute, st.wSecond);
    now = tb;

    std::vector<Msg> fresh;
    {
        std::lock_guard<std::mutex> lk(g_mtx);
        for (auto& m : raw) {
            if (m.text.empty() || m.text.size() > 400) continue;
            bool dots = true;
            for (wchar_t c : m.text) {
                if (c != L'.' && c != L'。' && c != L'·' && c != L' ' && c != L'\t') { dots = false; break; }
            }
            if (dots) continue;
            if (g_seen.count(m.text)) continue;
            g_seen.insert(m.text);
            Msg out;
            out.time = now;
            out.uuid = m.sender;
            out.sender = DisplaySender(m.sender);
            out.text = m.text;
            if (!m.sender.empty()) RememberSender(m.sender);
            fresh.push_back(out);
        }
    }
    {
        std::lock_guard<std::mutex> lk(g_pendMtx);
        for (auto& m : fresh) g_pending.push_back(m);
    }
    {
        wchar_t b[128];
        swprintf(b, 128, L"scan: fresh=%d", (int)fresh.size());
        LogDbg(b);
    }
    PostMessageW(g_hwnd, WM_APP + 1, 0, 0);
}

static void StartHotScan() {
    if (!g_scanner.IsOpen()) return;
    std::vector<uint64_t> hot;
    {
        std::lock_guard<std::mutex> lk(g_hotMtx);
        hot = g_hot;
    }
    if (hot.empty()) return;
    std::vector<Msg> raw;
    g_scanner.ScanHot(hot, raw);
    if (raw.empty()) return;

    SYSTEMTIME st; GetLocalTime(&st);
    wchar_t tb[16];
    swprintf(tb, 16, L"%02d:%02d:%02d", st.wHour, st.wMinute, st.wSecond);

    std::vector<Msg> fresh;
    {
        std::lock_guard<std::mutex> lk(g_mtx);
        for (auto& m : raw) {
            if (m.text.empty() || m.text.size() > 400) continue;
            bool dots = true;
            for (wchar_t c : m.text) {
                if (c != L'.' && c != L'。' && c != L'·' && c != L' ' && c != L'\t') { dots = false; break; }
            }
            if (dots) continue;
            if (g_seen.count(m.text)) continue;
            g_seen.insert(m.text);
            Msg o;
            o.time = tb;
            o.uuid = m.sender;
            o.sender = DisplaySender(m.sender);
            o.text = m.text;
            if (!m.sender.empty()) RememberSender(m.sender);
            fresh.push_back(o);
        }
    }
    if (fresh.empty()) return;
    {
        std::lock_guard<std::mutex> lk(g_pendMtx);
        for (auto& m : fresh) g_pending.push_back(m);
    }
    PostMessageW(g_hwnd, WM_APP + 1, 0, 0);
}

static void StartScan() {
    if (!g_scanner.IsOpen()) return;
    LogDbg(L"StartScan called");
    if (g_scanning.exchange(true)) { LogDbg(L"StartScan skipped (busy)"); return; }
    std::thread t([]() {
        DWORD t0 = GetTickCount();
        DoScanThread();
        g_lastMs = (int)(GetTickCount() - t0);
        g_scanning = false;
    });
    t.detach();
}

// ---------------- painting helpers ----------------
static void FillRectColor(HDC dc, RECT r, COLORREF c) {
    HBRUSH br = CreateSolidBrush(c);
    FillRect(dc, &r, br);
    DeleteObject(br);
}

static void RoundRectColor(HDC dc, RECT r, int rad, COLORREF fill, COLORREF border) {
    HBRUSH br = CreateSolidBrush(fill);
    HPEN pen = CreatePen(PS_SOLID, 1, border);
    HGDIOBJ ob = SelectObject(dc, br);
    HGDIOBJ op = SelectObject(dc, pen);
    RoundRect(dc, r.left, r.top, r.right, r.bottom, rad, rad);
    SelectObject(dc, ob);
    SelectObject(dc, op);
    DeleteObject(br);
    DeleteObject(pen);
}


static bool IsEmojiChar(wchar_t c);

struct RowInfo {
    int height = 0;
    int bubbleW = 0;
    int bubbleH = 0;
    std::vector<std::wstring> lines;
};
static std::vector<RowInfo> g_layout;

static void WrapText(HDC dc, const std::wstring& s, int maxW, HFONT f, std::vector<std::wstring>& out) {
    std::wstring line;
    int w = 0;
    size_t i = 0;
    while (i < s.size()) {
        int len = 1;
        if (s[i] >= 0xD800 && s[i] <= 0xDBFF && i + 1 < s.size()) len = 2;
        bool em = IsEmojiChar(s[i]);
        SelectObject(dc, em ? g_fEmoji : f);
        SIZE sz;
        GetTextExtentPoint32W(dc, s.c_str() + i, len, &sz);
        if (w + sz.cx > maxW && !line.empty()) {
            out.push_back(line);
            line.clear();
            w = 0;
        }
        line.append(s, i, len);
        w += sz.cx;
        i += len;
    }
    if (!line.empty()) out.push_back(line);
}

static void CalcLayout(HDC dc, int W) {
    g_layout.clear();
    int maxBubbleW = (W - 48) * 3 / 4;
    int maxTextW = maxBubbleW - 24;
    SelectObject(dc, g_fBody);
    for (auto& m : g_msgs) {
        RowInfo ri;
        WrapText(dc, m.text, maxTextW, g_fBody, ri.lines);
        if (ri.lines.empty()) ri.lines.push_back(L"");
        int bw = 0;
        for (auto& l : ri.lines) {
            SIZE sz;
            GetTextExtentPoint32W(dc, l.c_str(), (int)l.size(), &sz);
            if ((int)sz.cx > bw) bw = (int)sz.cx;
        }
        ri.bubbleW = std::min(bw + 24, maxBubbleW);
        if (ri.bubbleW < 60) ri.bubbleW = 60;
        ri.bubbleH = (int)ri.lines.size() * 18 + 14;
        ri.height = 22 + ri.bubbleH + 8;
        g_layout.push_back(ri);
    }
}

static bool IsEmojiChar(wchar_t c) {
    if (c >= 0xD800 && c <= 0xDBFF) return true;   // surrogate high (emoji pairs)
    if (c >= 0xDC00 && c <= 0xDFFF) return true;   // surrogate low
    if (c >= 0x2600 && c <= 0x27BF) return true;   // misc symbols / dingbats
    if (c >= 0x2B00 && c <= 0x2BFF) return true;   // arrows
    if (c >= 0xFE00 && c <= 0xFE0F) return true;   // variation selectors
    if (c >= 0x1F000 && c <= 0x1FAFF) return true; // (in case of non-surrogate)
    return false;
}

static void DrawTextMixed(HDC dc, const std::wstring& s, RECT r, COLORREF c, HFONT fText) {
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, c);
    int y = r.top + (r.bottom - r.top) / 2;
    int x = r.left;
    int maxX = r.right;
    size_t i = 0;
    while (i < s.size()) {
        int len = 1;
        if (s[i] >= 0xD800 && s[i] <= 0xDBFF && i + 1 < s.size()) len = 2;
        bool em = IsEmojiChar(s[i]);
        SelectObject(dc, em ? g_fEmoji : fText);
        SIZE sz;
        GetTextExtentPoint32W(dc, s.c_str() + i, len, &sz);
        if (x + sz.cx > maxX) {
            const wchar_t* dots = L"...";
            SelectObject(dc, fText);
            SIZE ds;
            GetTextExtentPoint32W(dc, dots, 3, &ds);
            if (x + ds.cx <= maxX) TextOutW(dc, x, y - ds.cy / 2, dots, 3);
            break;
        }
        TextOutW(dc, x, y - sz.cy / 2, s.c_str() + i, len);
        x += sz.cx;
        i += len;
    }
}

static void DrawTextC(HDC dc, const std::wstring& s, RECT r, COLORREF c, HFONT f, UINT flags) {
    SetTextColor(dc, c);
    HGDIOBJ of = SelectObject(dc, f);
    SetBkMode(dc, TRANSPARENT);
    DrawTextW(dc, s.c_str(), (int)s.size(), &r, flags | DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS);
    SelectObject(dc, of);
}

static int g_hoverBtn = -1;

static int ShowMsgCustom(HWND parent, const wchar_t* text, bool twoButtons);

static void DrawGlyph(HDC dc, int type, RECT r, COLORREF c) {
    HPEN pen = CreatePen(PS_SOLID, 1, c);
    HGDIOBJ op = SelectObject(dc, pen);
    int cx = (r.left + r.right) / 2;
    int cy = (r.top + r.bottom) / 2;
    if (type == 0) {
        MoveToEx(dc, cx - 5, cy, nullptr); LineTo(dc, cx + 5, cy);
    } else if (type == 1) {
        Rectangle(dc, cx - 4, cy - 4, cx + 5, cy + 5);
    } else {
        MoveToEx(dc, cx - 4, cy - 4, nullptr); LineTo(dc, cx + 5, cy + 5);
        MoveToEx(dc, cx + 4, cy - 4, nullptr); LineTo(dc, cx - 5, cy + 5);
    }
    SelectObject(dc, op);
    DeleteObject(pen);
}

static void ExportTxt(HWND hwnd) {
    wchar_t path[MAX_PATH] = L"";
    OPENFILENAMEW ofn;
    ZeroMemory(&ofn, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = L"文本文件 (*.txt)\0*.txt\0所有文件 (*.*)\0*.*\0";
    ofn.lpstrFile = path;
    ofn.nMaxFile = MAX_PATH;
    ofn.lpstrDefExt = L"txt";
    ofn.lpstrTitle = L"导出聊天记录";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (!GetSaveFileNameW(&ofn)) return;

    std::wstring all;
    for (auto& m : g_msgs) {
        all += L"[";
        all += m.time;
        all += L"] ";
        all += m.sender;
        all += L" | ";
        all += m.text;
        all += L"\r\n";
    }
    FILE* fp = _wfopen(path, L"wb");
    if (!fp) {
        ShowMsgCustom(hwnd, L"无法写入目标文件", false);
        return;
    }
    unsigned char bom[3] = { 0xEF, 0xBB, 0xBF };
    fwrite(bom, 1, 3, fp);
    if (!all.empty()) {
        int n = WideCharToMultiByte(CP_UTF8, 0, all.c_str(), (int)all.size(), nullptr, 0, nullptr, nullptr);
        std::string u(n, '\0');
        WideCharToMultiByte(CP_UTF8, 0, all.c_str(), (int)all.size(), &u[0], n, nullptr, nullptr);
        fwrite(u.data(), 1, u.size(), fp);
    }
    fclose(fp);
    wchar_t msg[512];
    swprintf(msg, 512, L"已导出 %d 条到：\r\n%s", (int)g_msgs.size(), path);
    ShowMsgCustom(hwnd, msg, false);
}


// ---------------- custom confirm box ----------------
static std::wstring g_cfText;
static int g_cfResult = 0;
static HWND g_cfWnd = nullptr;
static bool g_cfTwo = true;
static bool g_cfHover = false;
static int g_cfBtn = 0;

static void CfDrawButton(HDC dc, RECT r, const wchar_t* label, bool primary) {
    RoundRectColor(dc, r, 8, primary ? C_ACCENT : RGB(46, 46, 54), primary ? C_ACCENT : C_BORDER);
    DrawTextC(dc, label, r, primary ? RGB(255,255,255) : C_TEXT, g_fBody, DT_CENTER);
}

static LRESULT CALLBACK ConfirmProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);
        HDC mem = CreateCompatibleDC(dc);
        HBITMAP bmp = CreateCompatibleBitmap(dc, rc.right, rc.bottom);
        HGDIOBJ ob = SelectObject(mem, bmp);

        FillRectColor(mem, rc, C_PANEL);
        RECT acc = { 0, 0, rc.right, 3 };
        FillRectColor(mem, acc, C_ACCENT);

        RECT tr = { 20, 24, rc.right - 20, 80 };
        DrawTextC(mem, g_cfText, tr, C_TEXT, g_fBody, DT_CENTER | DT_WORDBREAK | DT_NOPREFIX);

        int bw = 80, bh = 30;
        int by = rc.bottom - bh - 16;
        int cancelX = rc.right - 20 - bw;
        int okX = cancelX - 10 - bw;

        if (g_cfTwo) {
            RECT rb = { cancelX, by, cancelX + bw, by + bh };
            bool hov = (g_cfBtn == 1);
            RoundRectColor(mem, rb, 8, hov ? RGB(58, 58, 68) : RGB(46, 46, 54), C_BORDER);
            DrawTextC(mem, L"取消", rb, C_TEXT, g_fBody, DT_CENTER);
        }
        {
            RECT rb = { okX, by, okX + bw, by + bh };
            CfDrawButton(mem, rb, L"确定", true);
        }

        BitBlt(dc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
        SelectObject(mem, ob);
        DeleteObject(bmp);
        DeleteDC(mem);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_MOUSEMOVE: {
        int x = GET_X_LPARAM(lp), y = GET_Y_LPARAM(lp);
        RECT rc;
        GetClientRect(hwnd, &rc);
        int bw = 80, bh = 30;
        int by = rc.bottom - bh - 16;
        int cancelX = rc.right - 20 - bw;
        int okX = cancelX - 10 - bw;
        int nb = -1;
        if (y >= by && y <= by + bh) {
            if (x >= okX && x <= okX + bw) nb = 0;
            else if (g_cfTwo && x >= cancelX && x <= cancelX + bw) nb = 1;
        }
        if (nb != g_cfBtn) { g_cfBtn = nb; InvalidateRect(hwnd, nullptr, FALSE); }
        TRACKMOUSEEVENT tme = { sizeof(tme), TME_LEAVE, hwnd, 0 };
        TrackMouseEvent(&tme);
        return 0;
    }
    case WM_MOUSELEAVE: {
        if (g_cfBtn != -1) { g_cfBtn = -1; InvalidateRect(hwnd, nullptr, FALSE); }
        return 0;
    }
    case WM_LBUTTONDOWN: {
        int x = GET_X_LPARAM(lp), y = GET_Y_LPARAM(lp);
        RECT rc;
        GetClientRect(hwnd, &rc);
        int bw = 80, bh = 30;
        int by = rc.bottom - bh - 16;
        int cancelX = rc.right - 20 - bw;
        int okX = cancelX - 10 - bw;
        if (y >= by && y <= by + bh) {
            if (x >= okX && x <= okX + bw) { g_cfResult = IDOK; DestroyWindow(hwnd); return 0; }
            if (g_cfTwo && x >= cancelX && x <= cancelX + bw) { g_cfResult = IDCANCEL; DestroyWindow(hwnd); return 0; }
        }
        return 0;
    }
    case WM_KEYDOWN: {
        if (wp == VK_RETURN) { g_cfResult = IDOK; DestroyWindow(hwnd); }
        else if (wp == VK_ESCAPE) { g_cfResult = IDCANCEL; DestroyWindow(hwnd); }
        return 0;
    }
    case WM_CLOSE:
        g_cfResult = IDCANCEL;
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        g_cfWnd = nullptr;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static int ShowMsgCustom(HWND parent, const wchar_t* text, bool twoButtons) {
    static bool registered = false;
    if (!registered) {
        WNDCLASSEXW wc = { 0 };
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = ConfirmProc;
        wc.hInstance = g_hInst;
        wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
        wc.hbrBackground = nullptr;
        wc.lpszClassName = L"SkyChatConfirm";
        wc.hIcon = (HICON)LoadImageW(g_hInst, MAKEINTRESOURCEW(1), IMAGE_ICON, 0, 0, LR_DEFAULTSIZE);
        RegisterClassExW(&wc);
        registered = true;
    }
    g_cfText = text;
    g_cfTwo = twoButtons;
    g_cfResult = 0;
    g_cfBtn = -1;

    int w = 340, h = 160;
    RECT pr;
    GetWindowRect(parent, &pr);
    int x = pr.left + ((pr.right - pr.left) - w) / 2;
    int y = pr.top + ((pr.bottom - pr.top) - h) / 2;

    EnableWindow(parent, FALSE);
    g_cfWnd = CreateWindowExW(WS_EX_DLGMODALFRAME, L"SkyChatConfirm", L"",
        WS_POPUP | WS_CAPTION | WS_SYSMENU, x, y, w, h, parent, nullptr, g_hInst, nullptr);
    int pref = 2;
    DwmSetWindowAttribute(g_cfWnd, 33, &pref, sizeof(pref));
    BOOL dark = TRUE;
    DwmSetWindowAttribute(g_cfWnd, 20, &dark, sizeof(dark));
    ShowWindow(g_cfWnd, SW_SHOW);
    UpdateWindow(g_cfWnd);
    SetForegroundWindow(g_cfWnd);

    MSG m;
    while (g_cfWnd && GetMessageW(&m, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(g_cfWnd, &m)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    EnableWindow(parent, TRUE);
    SetForegroundWindow(parent);
    return g_cfResult;
}


// ---------------- remarks editor ----------------
static HWND g_rmWnd = nullptr;
static std::vector<HWND> g_rmEdits;
static std::vector<std::wstring> g_rmKeys;
static HBRUSH g_rmBrush = nullptr;
static bool g_rmSaved = false;

static void SaveRemarksToFile() {
    std::wstring out = L"# \x53d1\x9001\x8005\x6620\x5c04\x8868\n# \u683c\u5f0f: UUID\u524d8\u4f4d = \u663e\u793a\u540d\n\n";
    std::lock_guard<std::mutex> lk(g_knownMtx);
    for (size_t i = 0; i < g_rmEdits.size() && i < g_rmKeys.size(); i++) {
        wchar_t buf[256] = { 0 };
        GetWindowTextW(g_rmEdits[i], buf, 255);
        std::wstring name = buf;
        while (!name.empty() && (name.front() == L' ' || name.front() == L'\t')) name.erase(name.begin());
        while (!name.empty() && (name.back() == L' ' || name.back() == L'\t')) name.pop_back();
        if (name.empty()) continue;
        out += g_rmKeys[i] + L" = " + name + L"\n";
        g_nameMap[g_rmKeys[i]] = name;
    }
    int n = WideCharToMultiByte(CP_UTF8, 0, out.c_str(), (int)out.size(), nullptr, 0, nullptr, nullptr);
    std::string u(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, out.c_str(), (int)out.size(), &u[0], n, nullptr, nullptr);
    FILE* fp = _wfopen((g_root + L"\\senders.txt").c_str(), L"wb");
    if (!fp) return;
    unsigned char bom[3] = { 0xEF, 0xBB, 0xBF };
    fwrite(bom, 1, 3, fp);
    fwrite(u.data(), 1, u.size(), fp);
    fclose(fp);
}

static LRESULT CALLBACK RemarksProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        if (!g_rmBrush) g_rmBrush = CreateSolidBrush(RGB(32, 32, 38));
        g_rmEdits.clear();
        g_rmKeys.clear();
        {
            std::lock_guard<std::mutex> lk(g_knownMtx);
            for (auto& k : g_knownSenders) g_rmKeys.push_back(k);
        }
        int y = 52;
        int shown = 0;
        for (size_t i = 0; i < g_rmKeys.size() && shown < 12; i++, shown++) {
            const std::wstring& key = g_rmKeys[i];
            HWND h = CreateWindowExW(0, L"EDIT", L"",
                WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                110, y, 300, 24, hwnd, (HMENU)(1000 + i), g_hInst, nullptr);
            SendMessageW(h, WM_SETFONT, (WPARAM)g_fBody, TRUE);
            auto it = g_nameMap.find(key);
            if (it != g_nameMap.end()) SetWindowTextW(h, it->second.c_str());
            g_rmEdits.push_back(h);
            y += 30;
        }
        return 0;
    }
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);
        HDC mem = CreateCompatibleDC(dc);
        HBITMAP bmp = CreateCompatibleBitmap(dc, rc.right, rc.bottom);
        HGDIOBJ ob = SelectObject(mem, bmp);
        FillRectColor(mem, rc, RGB(32, 32, 38));
        RECT acc = { 0, 0, rc.right, 3 };
        FillRectColor(mem, acc, C_ACCENT);

        RECT tr = { 20, 14, rc.right - 20, 40 };
        DrawTextC(mem, L"\x53d1\x9001\x8005\x5907\x6ce8", tr, C_TEXT, g_fBody, DT_LEFT);

        RECT hint = { 20, 38, rc.right - 20, 54 };
        DrawTextC(mem, L"\u586b UUID \u524d 8 \u4f4d\u5bf9\u5e94\u7684\u663e\u793a\u540d\uff0c\u7559\u7a7a\u5219\u4e0d\u663e\u793a", hint, C_DIM, g_fSmall, DT_LEFT);

        int y = 52;
        for (size_t i = 0; i < g_rmEdits.size(); i++) {
            RECT kr = { 20, y, 105, y + 24 };
            DrawTextC(mem, g_rmKeys[i], kr, C_ACCENT2, g_fSmall, DT_LEFT);
            y += 30;
        }

        int by = rc.bottom - 46;
        RECT okr = { rc.right - 200, by, rc.right - 110, by + 30 };
        RECT ccr = { rc.right - 100, by, rc.right - 10, by + 30 };
        RoundRectColor(mem, okr, 8, C_ACCENT, C_ACCENT);
        DrawTextC(mem, L"\u4fdd\u5b58", okr, RGB(255,255,255), g_fBody, DT_CENTER);
        RoundRectColor(mem, ccr, 8, RGB(46,46,54), C_BORDER);
        DrawTextC(mem, L"\u53d6\u6d88", ccr, C_TEXT, g_fBody, DT_CENTER);

        BitBlt(dc, 0, 0, rc.right, rc.bottom, mem, 0, 0, SRCCOPY);
        SelectObject(mem, ob);
        DeleteObject(bmp);
        DeleteDC(mem);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_CTLCOLOREDIT: {
        HDC dc = (HDC)wp;
        SetTextColor(dc, RGB(226, 226, 232));
        SetBkColor(dc, RGB(26, 26, 31));
        return (LRESULT)g_rmBrush;
    }
    case WM_LBUTTONDOWN: {
        int x = GET_X_LPARAM(lp), y = GET_Y_LPARAM(lp);
        RECT rc;
        GetClientRect(hwnd, &rc);
        int by = rc.bottom - 46;
        if (y >= by && y <= by + 30) {
            if (x >= rc.right - 200 && x <= rc.right - 110) {
                SaveRemarksToFile();
                g_rmSaved = true;
                DestroyWindow(hwnd);
            } else if (x >= rc.right - 100 && x <= rc.right - 10) {
                DestroyWindow(hwnd);
            }
        }
        return 0;
    }
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        for (auto h : g_rmEdits) DestroyWindow(h);
        g_rmEdits.clear();
        g_rmWnd = nullptr;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static int ShowRemarks(HWND parent) {
    static bool registered = false;
    if (!registered) {
        WNDCLASSEXW wc = { 0 };
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = RemarksProc;
        wc.hInstance = g_hInst;
        wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
        wc.lpszClassName = L"SkyChatRemarks";
        wc.hIcon = (HICON)LoadImageW(g_hInst, MAKEINTRESOURCEW(1), IMAGE_ICON, 0, 0, LR_DEFAULTSIZE);
        RegisterClassExW(&wc);
        registered = true;
    }
    size_t n = 0;
    {
        std::lock_guard<std::mutex> lk(g_knownMtx);
        n = g_knownSenders.size();
    }
    int rows = (int)std::min<size_t>(n, 12);
    if (rows == 0) rows = 1;
    int w = 440, h = 60 + rows * 30 + 70;
    RECT pr;
    GetWindowRect(parent, &pr);
    int x = pr.left + ((pr.right - pr.left) - w) / 2;
    int y = pr.top + ((pr.bottom - pr.top) - h) / 2;

    EnableWindow(parent, FALSE);
    g_rmSaved = false;
    g_rmWnd = CreateWindowExW(0, L"SkyChatRemarks", L"",
        WS_POPUP | WS_CAPTION | WS_SYSMENU, x, y, w, h, parent, nullptr, g_hInst, nullptr);
    int pref = 2;
    DwmSetWindowAttribute(g_rmWnd, 33, &pref, sizeof(pref));
    BOOL dark = TRUE;
    DwmSetWindowAttribute(g_rmWnd, 20, &dark, sizeof(dark));
    ShowWindow(g_rmWnd, SW_SHOW);
    UpdateWindow(g_rmWnd);
    SetForegroundWindow(g_rmWnd);

    MSG m;
    while (g_rmWnd && GetMessageW(&m, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(g_rmWnd, &m)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
    }
    EnableWindow(parent, TRUE);
    SetForegroundWindow(parent);
    return g_rmSaved ? IDOK : IDCANCEL;
}

// ---------------- window proc ----------------
static int g_btnX[5];
static int g_btnW = 78;

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        SetTimer(hwnd, 1, 200, nullptr);    // hot scan
        SetTimer(hwnd, 2, 15000, nullptr);  // full scan refresh
        return 0;
    }
    case WM_APP + 1: {
        bool atBottom = (g_scrollY >= g_maxScroll - 40);
        int added = 0;
        {
            std::lock_guard<std::mutex> lk(g_pendMtx);
            for (auto& m : g_pending) {
                g_msgs.push_back(m);
                AppendChat(m);
                g_total++;
                added++;
            }
            g_pending.clear();
        }
        if (added > 0) {
            if (atBottom) g_scrollY = 999999;
            wchar_t buf[160];
            swprintf(buf, 160, L"累计 %d 条   最近 +%d", g_total, added);
            g_status = buf;
        }
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }
    case WM_TIMER: {
        if (g_autoStop) return 0;
        if (wp == 1) StartHotScan();
        else if (wp == 2) StartScan();
        return 0;
    }
    case WM_SIZE:
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_GETMINMAXINFO: {
        MINMAXINFO* mmi = (MINMAXINFO*)lp;
        RECT r = { 0, 0, 470, 320 };
        AdjustWindowRect(&r, WS_OVERLAPPEDWINDOW, FALSE);
        mmi->ptMinTrackSize.x = r.right - r.left;
        mmi->ptMinTrackSize.y = r.bottom - r.top;
        return 0;
    }
    case WM_ERASEBKGND:
        return 1;

    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);
        int W = rc.right, H = rc.bottom;

        HDC mem = CreateCompatibleDC(dc);
        HBITMAP bmp = CreateCompatibleBitmap(dc, W, H);
        HGDIOBJ ob = SelectObject(mem, bmp);

        FillRectColor(mem, rc, C_BG);

        // top accent strip
        RECT acc = { 0, 0, W, 3 };
        FillRectColor(mem, acc, C_ACCENT);

        // status
        RECT sr = { 0, TITLE_H, W, TITLE_H + STATUS_H };
        FillRectColor(mem, sr, RGB(28, 28, 33));
        RECT stl = { 18, TITLE_H, W - 20, TITLE_H + STATUS_H };
        DrawTextC(mem, g_status, stl, C_DIM, g_fSmall, DT_LEFT);

        // chat list
        RECT lr = { 0, TITLE_H + STATUS_H, W, H - FOOTER_H };
        int listTop = lr.top, listBot = lr.bottom;
        CalcLayout(mem, W);

        int totalH = 0;
        for (auto& ri : g_layout) totalH += ri.height;
        int maxScroll = std::max(0, totalH - (listBot - listTop));
        g_maxScroll = maxScroll;
        if (g_scrollY > maxScroll) g_scrollY = maxScroll;
        if (g_scrollY < 0) g_scrollY = 0;

        HRGN clip = CreateRectRgn(listTop == lr.top ? lr.left : lr.left, lr.top, lr.right, lr.bottom);
        SelectClipRgn(mem, clip);

        int y = listTop - g_scrollY;
        HGDIOBJ of = SelectObject(mem, g_fBody);
        for (size_t i = 0; i < g_msgs.size(); i++) {
            const Msg& m = g_msgs[i];
            const RowInfo& ri = g_layout[i];
            if (y + ri.height >= listTop && y <= listBot) {
                bool self = (m.sender == L"自己");
                int bw = ri.bubbleW;
                int bh = ri.bubbleH;
                int bx = self ? (W - 16 - bw) : 16;
                int by = y + 22;

                std::wstring hdr = m.sender + L"  " + m.time;
                int hdrW = std::max(bw, 150);
                int hx = self ? (W - 16 - hdrW) : 16;
                RECT hr = { hx, y, hx + hdrW, y + 16 };
                DrawTextC(mem, hdr, hr, C_DIM, g_fSmall, self ? DT_RIGHT : DT_LEFT);

                COLORREF bg = self ? RGB(88, 74, 220) : RGB(44, 44, 53);
                COLORREF bd = self ? RGB(88, 74, 220) : RGB(56, 56, 66);
                RoundRectColor(mem, RECT{ bx, by, bx + bw, by + bh }, 10, bg, bd);

                COLORREF tc = self ? RGB(255,255,255) : C_TEXT;
                for (size_t li = 0; li < ri.lines.size(); li++) {
                    RECT tlr = { bx + 12, by + 7 + (int)li * 18, bx + bw - 12, by + 7 + (int)(li + 1) * 18 };
                    DrawTextMixed(mem, ri.lines[li], tlr, tc, g_fBody);
                }
            }
            y += ri.height;
        }
        SelectObject(mem, of);
        SelectClipRgn(mem, nullptr);
        DeleteObject(clip);

        // scrollbar
        if (maxScroll > 0) {
            int sbW = 5;
            int trackH = listBot - listTop;
            int viewH = trackH;
            int thumbH = std::max(30, trackH * viewH / std::max(1, totalH));
            int thumbY = listTop + (trackH - thumbH) * g_scrollY / std::max(1, maxScroll);
            RECT tk = { W - sbW - 3, listTop, W - 3, listBot };
            FillRectColor(mem, tk, RGB(34, 34, 40));
            RECT th = { W - sbW - 3, thumbY, W - 3, thumbY + thumbH };
            FillRectColor(mem, th, RGB(86, 86, 100));
        }

        // footer
        RECT fr = { 0, H - FOOTER_H, W, H };
        FillRectColor(mem, fr, C_PANEL);
        for (int i = 0; i < 5; i++) g_btnX[i] = 10 + (g_btnW + 8) * i;
        const wchar_t* labels[5] = { g_autoStop ? L"开始" : L"停止", L"备注", L"清空", L"导出", L"载入历史" };
        for (int i = 0; i < 5; i++) {
            RECT br = { g_btnX[i], H - FOOTER_H + 10, g_btnX[i] + g_btnW, H - FOOTER_H + 38 };
            bool primary = (i == 0 && g_autoStop);
            RoundRectColor(mem, br, 8,
                primary ? C_ACCENT : RGB(46, 46, 54),
                primary ? C_ACCENT : C_BORDER);
            RECT tr = br;
            if (i == 0 && !g_autoStop) {
                int cy = (br.top + br.bottom) / 2;
                int cx = br.left + 20;
                RECT ir = { cx - 5, cy - 5, cx + 6, cy + 6 };
                FillRectColor(mem, ir, RGB(224, 62, 74));
                tr.left += 28;
            }
            DrawTextC(mem, labels[i], tr, primary ? RGB(255,255,255) : C_TEXT, g_fBody, DT_CENTER);
        }

        BitBlt(dc, 0, 0, W, H, mem, 0, 0, SRCCOPY);
        SelectObject(mem, ob);
        DeleteObject(bmp);
        DeleteDC(mem);
        EndPaint(hwnd, &ps);
        return 0;
    }

    case WM_MOUSEWHEEL: {
        int delta = GET_WHEEL_DELTA_WPARAM(wp);
        g_scrollY -= delta / 120 * 58;
        if (g_scrollY < 0) g_scrollY = 0;
        InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    }

    case WM_LBUTTONDOWN: {
        int x = GET_X_LPARAM(lp), y = GET_Y_LPARAM(lp);
        RECT rc;
        GetClientRect(hwnd, &rc);
        if (y >= rc.bottom - FOOTER_H + 10 && y <= rc.bottom - FOOTER_H + 38) {
            for (int i = 0; i < 5; i++) {
                if (x >= g_btnX[i] && x <= g_btnX[i] + g_btnW) {
                    if (i == 0) {
                        g_autoStop = !g_autoStop;
                        if (!g_autoStop) { g_status = L"运行中"; StartScan(); }
                        else g_status = L"已暂停";
                    }
                    else if (i == 1) {
                        if (ShowRemarks(hwnd) == IDOK) {
                            for (auto& m : g_msgs) {
                                if (!m.uuid.empty()) m.sender = DisplaySender(m.uuid);
                            }
                            g_status = L"备注已保存";
                        }
                    }
                    else if (i == 2) {
                        if (ShowMsgCustom(hwnd, L"确定清空列表？\r\n已保存的 chat.txt 不受影响", true) == IDOK) {
                            g_msgs.clear();
                            g_scrollY = 0;
                            g_total = 0;
                            g_status = L"已清空显示";
                        }
                    }
                    else if (i == 3) {
                        ExportTxt(hwnd);
                    }
                    else if (i == 4) {
                        LoadHistory();
                    }
                    InvalidateRect(hwnd, nullptr, FALSE);
                    break;
                }
            }
        }
        return 0;
    }



    case WM_KEYDOWN:
        if (wp == VK_ESCAPE) { PostMessageW(hwnd, WM_CLOSE, 0, 0); return 0; }
        break;

    case WM_DESTROY:
        KillTimer(hwnd, 1);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

// ---------------- entry ----------------
static DWORD FindSkyPid() {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, L"Sky.exe") == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static bool IsElevated() {
    HANDLE hToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) return false;
    TOKEN_ELEVATION elev = { 0 };
    DWORD cb = sizeof(elev);
    bool ok = GetTokenInformation(hToken, TokenElevation, &elev, cb, &cb) != 0;
    CloseHandle(hToken);
    return ok && elev.TokenIsElevated != 0;
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int) {
    g_hInst = hInst;

    if (!IsElevated()) {
        wchar_t path[MAX_PATH];
        GetModuleFileNameW(nullptr, path, MAX_PATH);
        SHELLEXECUTEINFOW sei;
        ZeroMemory(&sei, sizeof(sei));
        sei.cbSize = sizeof(sei);
        sei.lpVerb = L"runas";
        sei.lpFile = path;
        sei.nShow = SW_SHOWNORMAL;
        if (ShellExecuteExW(&sei)) return 0;
    }
    g_root = ExeDir();
    g_pid = FindSkyPid();
    {
        std::wstring exePath = GetProcessPath(g_pid);
        if (!exePath.empty()) {
            size_t sep = exePath.find_last_of(L"\\/");
            if (sep != std::wstring::npos) {
                std::wstring cfg = exePath.substr(0, sep) + L"\\ThatSkyChatConfig";
                CreateDirectoryW(cfg.c_str(), nullptr);
                g_root = cfg;
            }
        }
    }
    if (!g_pid) {
        MessageBoxW(nullptr, L"未找到 Sky.exe，请先启动游戏", L"Sky 聊天记录", MB_ICONWARNING);
        return 0;
    }
    bool scannerOk = false;
    try { scannerOk = g_scanner.Open(g_pid); } catch (...) { scannerOk = false; }
    if (!scannerOk) {
        MessageBoxW(nullptr, L"无法读取游戏内存，请以管理员身份运行", L"Sky 聊天记录", MB_ICONERROR);
        return 0;
    }
    LoadMap();
    {
        std::wstring exePath = GetProcessPath(g_pid);
        if (!exePath.empty()) g_selfUuid = ReadSelfUuidFromPrefs(exePath);
    }
    g_autoStop = true;
    g_status = L"未开始";

    g_fTitle = CreateFontW(-20, 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET,
        OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Microsoft YaHei UI");
    g_fBody = CreateFontW(-13, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET,
        OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Microsoft YaHei UI");
    g_fSmall = CreateFontW(-11, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET,
        OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Microsoft YaHei UI");
    g_fEmoji = CreateFontW(-14, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET,
        OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI Emoji");

    WNDCLASSEXW wc = { 0 };
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hIcon = (HICON)LoadImageW(hInst, MAKEINTRESOURCEW(1), IMAGE_ICON, 0, 0, LR_DEFAULTSIZE);
    wc.hIconSm = (HICON)LoadImageW(hInst, MAKEINTRESOURCEW(1), IMAGE_ICON, 16, 16, 0);
    wc.lpszClassName = L"SkyChatNative";
    RegisterClassExW(&wc);

    int W = 520, H = 360;
    int sx = (GetSystemMetrics(SM_CXSCREEN) - W) / 2;
    int sy = (GetSystemMetrics(SM_CYSCREEN) - H) / 2;

    g_hwnd = CreateWindowExW(0, L"SkyChatNative", L"Sky 聊天记录",
        WS_OVERLAPPEDWINDOW,
        sx, sy, W, H, nullptr, nullptr, hInst, nullptr);
    if (!g_hwnd) return 0;

    // rounded corners + dark title (Win11)
    int pref = 2; // DWMWCP_ROUND
    DwmSetWindowAttribute(g_hwnd, 33, &pref, sizeof(pref));
    BOOL dark = TRUE;
    DwmSetWindowAttribute(g_hwnd, 20, &dark, sizeof(dark));

    ShowWindow(g_hwnd, SW_SHOW);
    UpdateWindow(g_hwnd);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}

/* ClockSync - set the clock of a Windows Mobile / CE device from internet
 * time servers (SNTP, RFC 4330), at every boot and whenever the network
 * connects.
 *
 * Copyright (C) 2026 the CeHttps authors. GPLv3 (see LICENSE).
 *
 * ClockSync.exe              tap it: sync now, show the result, offer to install
 * ClockSync.exe /install     install (copy to \Application, boot shortcuts, network trigger)
 * ClockSync.exe /uninstall   remove the shortcuts and the network trigger
 * ClockSync.exe /boot        silent: used by the boot shortcuts (retries until online)
 * ClockSync.exe /version     show the version
 * (started by Windows with "AppRunAtNetConnect" when a network connects: silent)
 *
 * Safeguards
 *  - Each request carries a random nonce that the reply must echo, and the
 *    reply must come from the address it was sent to.
 *  - Replies from unsynchronised or inaccurate servers are rejected (leap
 *    indicator, stratum, root delay/dispersion, round trip).
 *  - Corrections over an hour need a second server to agree within 2 s.
 *  - Kiss-o'-Death (RATE / DENY / RSTR) makes a server sit out 24 hours.
 *  - Network-triggered syncs are limited to one per 10 minutes.
 *  - NTP era rollover (2036) handled; valid until 2104.
 */
#ifndef CLOCKSYNC_TEST
#include <winsock2.h>
#include <windows.h>
#include <notify.h>
#endif
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define CLOCKSYNC_VERSION   "1.0.1"
#define CLOCKSYNC_VERSION_W L"1.0.1"

#ifdef _MSC_VER
typedef unsigned __int64 u64;
typedef __int64 s64;
#define U64(x) x##ui64
#else
typedef unsigned long long u64;
typedef long long s64;
#define U64(x) x##ULL
#endif

/* 1601-01-01 (FILETIME epoch) to 1900-01-01 (NTP epoch), in seconds. */
#define NTP_TO_FILETIME_SECONDS U64(9435484800)
#define TICKS_PER_SECOND        U64(10000000)
#define TICKS_PER_MS            U64(10000)

/* Limits */
#define MAX_RTT_MS            5000     /* round trip longer than this: unreliable   */
#define MAX_ROOT_DIST_MS      1000     /* server's own claimed error                */
#define AGREE_MS              2000     /* two servers count as agreeing             */
#define DEFAULT_MIN_SECONDS   2        /* don't touch the clock for less than this  */
#define DEFAULT_CONFIRM_SECS  3600     /* corrections above this need a 2nd server  */
#define NET_TRIGGER_GAP_MIN   10       /* network-triggered syncs at most this often */
#define KOD_BACKOFF_HOURS     24
#define MAX_SERVERS           8
#define DNS_TIMEOUT_MS        4000     /* abandon a name lookup after this         */

/* ======================================================================= */
/*  Pure logic (no Win32): reply parsing and the agreement rule            */
/* ======================================================================= */

/* Reply validation result codes */
#define R_OK          0
#define R_SHORT       1
#define R_MODE        2
#define R_ALARM       3   /* leap indicator 3: server clock not synchronised */
#define R_KOD         4   /* Kiss-o'-Death                                   */
#define R_STRATUM     5
#define R_NONCE       6   /* originate timestamp doesn't match our request   */
#define R_ROOTDIST    7
#define R_EMPTY       8
#define R_RANGE       9   /* outside 2025..2104                              */

static u64 be32(const unsigned char* p)
{
    return ((u64)p[0] << 24) | ((u64)p[1] << 16) | ((u64)p[2] << 8) | p[3];
}

/* NTP short format (16.16 seconds) -> ms */
static unsigned long short_ms(const unsigned char* p)
{
    u64 v = be32(p);
    return (unsigned long)((v * 1000) >> 16);
}

/* FILETIME ticks for 2025-01-01 and 2105-01-01, for range checks. */
#define TICKS_2025 U64(133801632000000000)
#define TICKS_2105 U64(159046848000000000)

/* Validate a server reply to the request whose transmit timestamp was
   nonceHi.nonceLo; on success stores the server's time (FILETIME ticks, UTC,
   half the round trip added) in *out. kod receives the 4-letter code. */
static int parse_reply(const unsigned char* pkt, int n, unsigned long nonceHi, unsigned long nonceLo,
                       unsigned long rttMs, u64* out, char* kod)
{
    int li, mode, stratum;
    u64 secs, frac, t;

    if (n < 48) return R_SHORT;
    li = pkt[0] >> 6;
    mode = pkt[0] & 7;
    stratum = pkt[1];
    if (mode != 4 && mode != 5) return R_MODE;
    if (stratum == 0) {                                   /* Kiss-o'-Death */
        memcpy(kod, pkt + 12, 4);
        kod[4] = '\0';
        return R_KOD;
    }
    if (stratum > 15) return R_STRATUM;
    if (li == 3) return R_ALARM;
    if (be32(pkt + 24) != nonceHi || be32(pkt + 28) != nonceLo) return R_NONCE;
    /* root delay / 2 + root dispersion = the server's own error bound */
    if (short_ms(pkt + 4) / 2 + short_ms(pkt + 8) > MAX_ROOT_DIST_MS) return R_ROOTDIST;

    secs = be32(pkt + 40);
    frac = be32(pkt + 44);
    if (secs == 0 && frac == 0) return R_EMPTY;
    /* Era 1 starts 2036-02-07: small values mean the counter wrapped. */
    if (secs < U64(0x80000000)) secs += U64(0x100000000);

    t = (secs + NTP_TO_FILETIME_SECONDS) * TICKS_PER_SECOND
      + ((frac * TICKS_PER_SECOND) >> 32)
      + (u64)(rttMs / 2) * TICKS_PER_MS;
    if (t < TICKS_2025 || t >= TICKS_2105) return R_RANGE;
    *out = t;
    return R_OK;
}

static const char* reason(int r)
{
    switch (r) {
    case R_SHORT:    return "short reply";
    case R_MODE:     return "not a server reply";
    case R_ALARM:    return "server clock not synchronised";
    case R_KOD:      return "server asks us to stop (Kiss-o'-Death)";
    case R_STRATUM:  return "server not synchronised (stratum)";
    case R_NONCE:    return "reply doesn't match our request";
    case R_ROOTDIST: return "server too inaccurate";
    case R_EMPTY:    return "empty timestamp";
    case R_RANGE:    return "implausible time";
    default:         return "ok";
    }
}

static s64 iabs64(s64 v) { return v < 0 ? -v : v; }

/* Decide what to do with the offsets (server - local, ticks) collected so far.
   Returns: 1 = set the clock to offsets[*pick], 0 = no change needed,
   -1 = need another opinion, -2 = servers disagree (give up). */
static int decide(const s64* offs, int count, int moreAvailable, int strict,
                  s64 minTicks, s64 confirmTicks, int* pick)
{
    int i, j;
    if (count == 0) return -1;
    if (iabs64(offs[0]) <= minTicks) { *pick = 0; return 0; }
    if (iabs64(offs[0]) <= confirmTicks) { *pick = 0; return 1; }
    /* big correction: look for two servers that agree */
    for (i = 0; i < count; i++)
        for (j = i + 1; j < count; j++)
            if (iabs64(offs[i] - offs[j]) <= (s64)AGREE_MS * (s64)TICKS_PER_MS) {
                *pick = j;                       /* the more recent of the pair */
                return iabs64(offs[j]) <= minTicks ? 0 : 1;
            }
    if (moreAvailable) return -1;
    if (count == 1 && !strict) { *pick = 0; return 1; }   /* only one reachable: accept, logged */
    return -2;
}

#ifndef CLOCKSYNC_TEST
/* ======================================================================= */
/*  Device side                                                            */
/* ======================================================================= */

#define INSTALL_DIR   L"\\Application\\ClockSync"
#define INSTALL_EXE   L"\\Application\\ClockSync\\ClockSync.exe"
#define LOG_FILE      L"\\Application\\ClockSync\\ClockSync.log"
#define LOG_OLD       L"\\Application\\ClockSync\\ClockSync.old.log"
#define INI_FILE      L"\\Application\\ClockSync\\ClockSync.ini"
#define APP_STARTUP   L"\\Application\\Startup"
#define LNK_APP       L"\\Application\\Startup\\ClockSync.lnk"
#define LNK_WIN       L"\\Windows\\StartUp\\ClockSync.lnk"
#define REG_KEY       L"Software\\ClockSync"
#define TITLE         L"ClockSync"

static char g_servers[MAX_SERVERS][64];
static int  g_serverCount = 0;
static int  g_minSeconds = DEFAULT_MIN_SECONDS;
static int  g_confirmSeconds = DEFAULT_CONFIRM_SECS;
static int  g_strict = 0;

static const char* DEFAULT_SERVERS[] = { "time.nist.gov", "pool.ntp.org", "time.google.com", "time.windows.com" };

/* ---- log ------------------------------------------------------------- */

static void log_line(const char* text)
{
    HANDLE f;
    SYSTEMTIME st;
    char line[400];
    DWORD written, size;
    int n;

    CreateDirectory(INSTALL_DIR, NULL);
    f = CreateFile(LOG_FILE, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        size = GetFileSize(f, NULL);
        CloseHandle(f);
        if (size != 0xFFFFFFFF && size > 32 * 1024) {       /* keep the previous log */
            DeleteFile(LOG_OLD);
            MoveFile(LOG_FILE, LOG_OLD);
        }
    }
    f = CreateFile(LOG_FILE, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    SetFilePointer(f, 0, NULL, FILE_END);
    GetLocalTime(&st);
    n = _snprintf(line, sizeof(line) - 3, "%04d-%02d-%02d %02d:%02d:%02d  %s",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, text);
    if (n < 0) n = sizeof(line) - 3;
    line[n++] = '\r';
    line[n++] = '\n';
    WriteFile(f, line, n, &written, NULL);
    CloseHandle(f);
}

/* ---- settings (ClockSync.ini) ---------------------------------------- */

static void load_settings(void)
{
    HANDLE f;
    char buf[2048];
    DWORD got = 0;
    char* line;
    char* next;
    int i;

    g_serverCount = 0;
    f = CreateFile(INI_FILE, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        ReadFile(f, buf, sizeof(buf) - 1, &got, NULL);
        CloseHandle(f);
    }
    buf[got] = '\0';
    for (line = buf; line != NULL && *line != '\0'; line = next) {
        char* eq;
        char* end;
        next = strchr(line, '\n');
        if (next != NULL) *next++ = '\0';
        while (*line == ' ' || *line == '\t') line++;
        end = line + strlen(line);
        while (end > line && (end[-1] == '\r' || end[-1] == ' ' || end[-1] == '\t')) *--end = '\0';
        if (*line == '#' || *line == ';' || *line == '\0') continue;
        eq = strchr(line, '=');
        if (eq == NULL) continue;
        *eq++ = '\0';
        while (*eq == ' ') eq++;
        if (_stricmp(line, "server") == 0 && g_serverCount < MAX_SERVERS && strlen(eq) > 0 && strlen(eq) < 64) {
            strcpy(g_servers[g_serverCount++], eq);
        } else if (_stricmp(line, "min_seconds") == 0) {
            int v = atoi(eq); if (v >= 1 && v <= 3600) g_minSeconds = v;
        } else if (_stricmp(line, "confirm_over_seconds") == 0) {
            int v = atoi(eq); if (v >= 60) g_confirmSeconds = v;
        } else if (_stricmp(line, "require_confirmation") == 0) {
            g_strict = atoi(eq) != 0;
        }
    }
    if (g_serverCount == 0)
        for (i = 0; i < (int)(sizeof(DEFAULT_SERVERS) / sizeof(DEFAULT_SERVERS[0])); i++)
            strcpy(g_servers[g_serverCount++], DEFAULT_SERVERS[i]);
}

static void write_default_ini(void)
{
    static const char ini[] =
        "# ClockSync settings. Lines starting with # are comments.\r\n"
        "# Time servers, tried in order (up to 8). Put your company's NTP server\r\n"
        "# first if your network blocks public ones.\r\n"
        "server=time.nist.gov\r\n"
        "server=pool.ntp.org\r\n"
        "server=time.google.com\r\n"
        "server=time.windows.com\r\n"
        "\r\n"
        "# Leave the clock alone if it is off by no more than this many seconds.\r\n"
        "min_seconds=2\r\n"
        "\r\n"
        "# Corrections larger than this need two servers to agree.\r\n"
        "confirm_over_seconds=3600\r\n"
        "\r\n"
        "# 1 = never make a large correction from a single server.\r\n"
        "require_confirmation=0\r\n";
    HANDLE f;
    DWORD w;
    if (GetFileAttributes(INI_FILE) != 0xFFFFFFFF) return;     /* keep the customer's */
    f = CreateFile(INI_FILE, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    WriteFile(f, ini, sizeof(ini) - 1, &w, NULL);
    CloseHandle(f);
}

/* ---- small registry state: last success, KoD back-off ----------------- */

static u64 now_ticks(void)
{
    SYSTEMTIME st;
    FILETIME ft;
    GetSystemTime(&st);
    SystemTimeToFileTime(&st, &ft);
    return ((u64)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
}

static u64 reg_get(const WCHAR* name)
{
    HKEY k;
    u64 v = 0;
    DWORD type, size = sizeof(v);
    if (RegOpenKeyEx(HKEY_LOCAL_MACHINE, REG_KEY, 0, 0, &k) != ERROR_SUCCESS) return 0;
    if (RegQueryValueEx(k, name, NULL, &type, (BYTE*)&v, &size) != ERROR_SUCCESS || type != REG_BINARY || size != sizeof(v)) v = 0;
    RegCloseKey(k);
    return v;
}

static void reg_set(const WCHAR* name, u64 v)
{
    HKEY k;
    DWORD disp;
    if (RegCreateKeyEx(HKEY_LOCAL_MACHINE, REG_KEY, 0, NULL, 0, 0, NULL, &k, &disp) != ERROR_SUCCESS) return;
    RegSetValueEx(k, name, 0, REG_BINARY, (const BYTE*)&v, sizeof(v));
    RegCloseKey(k);
}

static void kod_name(int i, WCHAR* out)
{
    _snwprintf(out, 63, L"Backoff%d_%S", i, g_servers[i]);
    out[63] = L'\0';
}

/* ---- name lookup with a time limit ----------------------------------- */

/* Windows CE's resolver can block for minutes while a fresh Wi-Fi connection
   gets its DNS working, and gethostbyname can't be interrupted. So the lookup
   runs on a helper thread; if it takes too long we stop waiting and leave it
   to finish (and free the job) on its own. */
typedef struct {
    char          host[64];
    volatile LONG refs;
    volatile LONG done;
    unsigned long addr;
    int           err;
} dnsjob;

static volatile LONG g_dnsPending = 0;     /* helper threads still inside gethostbyname */
#define MAX_DNS_PENDING 4

static void dnsjob_release(dnsjob* j)
{
    if (InterlockedDecrement((LONG*)&j->refs) == 0) free(j);
}

static DWORD WINAPI dns_thread(LPVOID p)
{
    dnsjob* j = (dnsjob*)p;
    struct hostent* he = gethostbyname(j->host);
    if (he != NULL && he->h_addr_list[0] != NULL && he->h_length == 4)
        memcpy(&j->addr, he->h_addr_list[0], 4);
    else
        j->err = WSAGetLastError();
    InterlockedExchange((LONG*)&j->done, 1);
    InterlockedDecrement((LONG*)&g_dnsPending);
    dnsjob_release(j);
    return 0;
}

/* Returns 1 and the IPv4 address, 0 on failure (*timedOut set if it hung). */
static int resolve(const char* host, unsigned long* addr, int* err, int* timedOut)
{
    dnsjob* j;
    HANDLE t;
    int ok;

    *err = 0;
    *timedOut = 0;
    /* Too many lookups already stuck: don't start another (use the cache). */
    if (InterlockedIncrement((LONG*)&g_dnsPending) > MAX_DNS_PENDING) {
        InterlockedDecrement((LONG*)&g_dnsPending);
        *timedOut = 1;
        return 0;
    }
    j = (dnsjob*)calloc(1, sizeof(dnsjob));
    if (j == NULL) { InterlockedDecrement((LONG*)&g_dnsPending); return 0; }
    strncpy(j->host, host, sizeof(j->host) - 1);
    j->refs = 2;                                   /* us + the helper thread */
    t = CreateThread(NULL, 0, dns_thread, j, 0, NULL);
    if (t == NULL) {                               /* no thread: look it up directly */
        j->refs = 1;
        dns_thread(j);                             /* releases its reference: j freed */
        return 0;
    }
    WaitForSingleObject(t, DNS_TIMEOUT_MS);
    CloseHandle(t);
    ok = j->done && j->addr != 0;
    if (ok) *addr = j->addr;
    else if (!j->done) *timedOut = 1;
    else *err = j->err;
    dnsjob_release(j);
    return ok;
}

/* Last good address of each server, used when DNS is slow or broken. */
static void cache_name(int i, WCHAR* out)
{
    _snwprintf(out, 63, L"Addr%d_%S", i, g_servers[i]);
    out[63] = L'\0';
}

/* ---- one query ------------------------------------------------------- */

static unsigned long random32(void)
{
    static unsigned long s = 0;
    if (s == 0) s = GetTickCount() ^ (unsigned long)now_ticks() ^ (unsigned long)GetCurrentProcessId();
    s = s * 1103515245UL + 12345UL;
    return (s >> 16) ^ (s << 16) ^ GetTickCount();
}

/* Returns R_OK and the server time in *out, an R_* code, or -1 for a network
   problem (message in err). */
static int query(int idx, u64* out, char* err, int errCap)
{
    const char* server = g_servers[idx];
    struct sockaddr_in sa, from;
    int fromLen = sizeof(from);
    SOCKET s;
    unsigned char pkt[68];
    fd_set fds;
    struct timeval tv;
    DWORD sent;
    unsigned long rtt, nonceHi, nonceLo;
    int n, r;
    char kod[5];
    WCHAR kname[64];
    u64 until;

    kod_name(idx, kname);
    until = reg_get(kname);
    if (until != 0 && now_ticks() < until) {
        _snprintf(err, errCap - 1, "%s: skipped (asked us to back off)", server);
        return -1;
    }

    {
        unsigned long ip = 0;
        int dnsErr, hung;
        WCHAR cname[64];
        DWORD t0 = GetTickCount();
        cache_name(idx, cname);
        if (resolve(server, &ip, &dnsErr, &hung)) {
            reg_set(cname, (u64)ip);               /* remember it for next time */
        } else {
            ip = (unsigned long)reg_get(cname);
            if (ip == 0) {
                if (hung) _snprintf(err, errCap - 1, "%s: DNS lookup timed out after %d ms", server, DNS_TIMEOUT_MS);
                else      _snprintf(err, errCap - 1, "%s: DNS lookup failed (%d)", server, dnsErr);
                return -1;
            }
            {
                char why[96];
                _snprintf(why, sizeof(why) - 1, "%s: DNS %s after %lu ms, using its last known address",
                          server, hung ? "timed out" : "failed", (unsigned long)(GetTickCount() - t0));
                why[sizeof(why) - 1] = '\0';
                log_line(why);
            }
        }
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(123);
        sa.sin_addr.s_addr = ip;
    }

    s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) { _snprintf(err, errCap - 1, "socket() failed (%d)", WSAGetLastError()); return -1; }

    memset(pkt, 0, 48);
    pkt[0] = 0x23;                       /* LI 0, version 4, mode 3 (client) */
    nonceHi = random32();
    nonceLo = random32();
    pkt[40] = (unsigned char)(nonceHi >> 24); pkt[41] = (unsigned char)(nonceHi >> 16);
    pkt[42] = (unsigned char)(nonceHi >> 8);  pkt[43] = (unsigned char)nonceHi;
    pkt[44] = (unsigned char)(nonceLo >> 24); pkt[45] = (unsigned char)(nonceLo >> 16);
    pkt[46] = (unsigned char)(nonceLo >> 8);  pkt[47] = (unsigned char)nonceLo;

    sent = GetTickCount();
    if (sendto(s, (const char*)pkt, 48, 0, (struct sockaddr*)&sa, sizeof(sa)) != 48) {
        _snprintf(err, errCap - 1, "%s: send failed (%d)", server, WSAGetLastError());
        closesocket(s);
        return -1;
    }
    for (;;) {                                /* ignore packets from anyone else */
        DWORD waited = GetTickCount() - sent;
        if (waited >= 3000) { _snprintf(err, errCap - 1, "%s: no reply", server); closesocket(s); return -1; }
        FD_ZERO(&fds);
        FD_SET(s, &fds);
        tv.tv_sec = (3000 - waited) / 1000;
        tv.tv_usec = ((3000 - waited) % 1000) * 1000;
        if (select(0, &fds, NULL, NULL, &tv) <= 0) { _snprintf(err, errCap - 1, "%s: no reply", server); closesocket(s); return -1; }
        fromLen = sizeof(from);
        n = recvfrom(s, (char*)pkt, sizeof(pkt), 0, (struct sockaddr*)&from, &fromLen);
        if (n > 0 && from.sin_addr.s_addr == sa.sin_addr.s_addr && from.sin_port == sa.sin_port) break;
    }
    rtt = GetTickCount() - sent;
    closesocket(s);

    if (rtt > MAX_RTT_MS) { _snprintf(err, errCap - 1, "%s: round trip too slow (%lu ms)", server, rtt); return -1; }
    r = parse_reply(pkt, n, nonceHi, nonceLo, rtt, out, kod);
    if (r == R_KOD) {
        if (strcmp(kod, "RATE") == 0 || strcmp(kod, "DENY") == 0 || strcmp(kod, "RSTR") == 0) {
            reg_set(kname, now_ticks() + (u64)KOD_BACKOFF_HOURS * 3600 * TICKS_PER_SECOND);
            _snprintf(err, errCap - 1, "%s: %s (%s) - skipping it for %d hours", server, reason(r), kod, KOD_BACKOFF_HOURS);
        } else {
            _snprintf(err, errCap - 1, "%s: %s (%s)", server, reason(r), kod);
        }
        return r;
    }
    if (r != R_OK) _snprintf(err, errCap - 1, "%s: %s", server, reason(r));
    return r;
}

static void describe_offset(s64 ticks, char* buf, int cap)
{
    s64 a = iabs64(ticks);
    s64 secs = a / (s64)TICKS_PER_SECOND;
    const char* dir = ticks > 0 ? "slow" : "fast";
    if (secs < 1)            _snprintf(buf, cap - 1, "less than a second");
    else if (secs < 120)     _snprintf(buf, cap - 1, "%d s %s", (int)secs, dir);
    else if (secs < 7200)    _snprintf(buf, cap - 1, "%d min %s", (int)(secs / 60), dir);
    else if (secs < 172800)  _snprintf(buf, cap - 1, "%d hours %s", (int)(secs / 3600), dir);
    else                     _snprintf(buf, cap - 1, "%d days %s", (int)(secs / 86400), dir);
}

/* ---- one sync -------------------------------------------------------- */

/* Returns 1 if the clock is now right. */
static int sync_once(char* result, int cap)
{
    s64 offs[MAX_SERVERS];
    int from[MAX_SERVERS];
    int count = 0, i, pick = 0, d = -1;
    char err[200];
    char what[64];

    err[0] = '\0';
    for (i = 0; i < g_serverCount; i++) {
        u64 server;
        int r = query(i, &server, err, sizeof(err));
        if (r != R_OK) { log_line(err); continue; }
        offs[count] = (s64)(server - now_ticks());
        from[count] = i;
        count++;
        d = decide(offs, count, i + 1 < g_serverCount, g_strict,
                   (s64)g_minSeconds * (s64)TICKS_PER_SECOND,
                   (s64)g_confirmSeconds * (s64)TICKS_PER_SECOND, &pick);
        if (d != -1) break;
    }
    if (count == 0) {
        _snprintf(result, cap - 1, "No time server reachable (%s)", err);
        return 0;
    }
    if (d == -1) d = decide(offs, count, 0, g_strict, (s64)g_minSeconds * (s64)TICKS_PER_SECOND,
                            (s64)g_confirmSeconds * (s64)TICKS_PER_SECOND, &pick);
    if (d == -2) {
        describe_offset(offs[0], what, sizeof(what));
        _snprintf(result, cap - 1, "Not changed: servers disagree (first says the clock is %s)", what);
        log_line(result);
        return 0;
    }

    describe_offset(offs[pick], what, sizeof(what));
    if (d == 0) {
        _snprintf(result, cap - 1, "Clock already right (%s, off by %s)", g_servers[from[pick]], what);
    } else {
        /* Re-read the clock: time has passed since that server answered. */
        u64 target = now_ticks() + (u64)offs[pick];
        FILETIME ft;
        SYSTEMTIME st;
        ft.dwLowDateTime = (DWORD)target;
        ft.dwHighDateTime = (DWORD)(target >> 32);
        if (!FileTimeToSystemTime(&ft, &st) || !SetSystemTime(&st)) {
            _snprintf(result, cap - 1, "Couldn't set the clock (error %d)", (int)GetLastError());
            log_line(result);
            return 0;
        }
        /* No broadcast needed: on Windows CE, SetSystemTime itself fires the
           system time-change notification that clocks on screen listen to. */
        _snprintf(result, cap - 1, "Clock corrected: it was %s (%s%s)", what, g_servers[from[pick]],
                  count == 1 && iabs64(offs[pick]) > (s64)g_confirmSeconds * (s64)TICKS_PER_SECOND
                      ? ", unconfirmed: only one server answered" : count > 1 ? ", confirmed by 2 servers" : "");
    }
    reg_set(L"LastSuccess", now_ticks());
    log_line(result);
    return 1;
}

/* ---- install --------------------------------------------------------- */

static int file_exists(const WCHAR* path)
{
    return GetFileAttributes(path) != 0xFFFFFFFF;
}

/* A CE shortcut is a text file: <length>#<command line> */
static int write_shortcut(const WCHAR* lnk, const WCHAR* target, const WCHAR* args)
{
    char cmd[300], body[320];
    HANDLE f;
    DWORD written = 0;
    int n;
    n = _snprintf(cmd, sizeof(cmd) - 1, "\"%S\" %S", target, args);
    if (n < 0) return 0;
    cmd[n] = '\0';
    n = _snprintf(body, sizeof(body) - 1, "%d#%s", n, cmd);
    if (n < 0) return 0;
    f = CreateFile(lnk, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    WriteFile(f, body, n, &written, NULL);
    CloseHandle(f);
    return written == (DWORD)n;
}

static void register_net_trigger(void)
{
    /* Re-done at every start: the registration doesn't survive a cold boot. */
    if (!CeRunAppAtEvent(INSTALL_EXE, NOTIFICATION_EVENT_NET_CONNECT))
        log_line("couldn't register the network-connect trigger");
}

static int install(WCHAR* msg, int cap)
{
    WCHAR self[MAX_PATH];
    int ok = 1;

    GetModuleFileName(NULL, self, MAX_PATH);
    CreateDirectory(INSTALL_DIR, NULL);
    if (_wcsicmp(self, INSTALL_EXE) != 0 && !CopyFile(self, INSTALL_EXE, FALSE)) {
        _snwprintf(msg, cap - 1, L"Couldn't copy ClockSync to %s (error %d).", INSTALL_EXE, (int)GetLastError());
        msg[cap - 1] = L'\0';
        return 0;
    }
    write_default_ini();
    CreateDirectory(APP_STARTUP, NULL);
    if (!write_shortcut(LNK_APP, INSTALL_EXE, L"/boot")) ok = 0;
    if (!write_shortcut(LNK_WIN, INSTALL_EXE, L"/boot")) ok = 0;
    register_net_trigger();
    log_line(ok ? "installed version " CLOCKSYNC_VERSION : "installed, but a boot shortcut could not be written");
    _snwprintf(msg, cap - 1, ok
        ? L"Installed.\r\n\r\nClockSync now sets the clock at every boot and whenever the network connects.\r\n\r\nSettings: %s\r\nLog: %s"
        : L"Installed, but a boot shortcut could not be written.\r\n\r\nSettings: %s\r\nLog: %s", INI_FILE, LOG_FILE);
    msg[cap - 1] = L'\0';
    return ok;
}

static void uninstall(WCHAR* msg, int cap)
{
    CeRunAppAtEvent(INSTALL_EXE, NOTIFICATION_EVENT_NONE);
    DeleteFile(LNK_APP);
    DeleteFile(LNK_WIN);
    log_line("uninstalled (files in \\Application\\ClockSync kept)");
    _snwprintf(msg, cap - 1,
        L"ClockSync won't run automatically any more.\r\n\r\nYou can delete %s yourself.", INSTALL_DIR);
    msg[cap - 1] = L'\0';
}

/* ---- main ------------------------------------------------------------ */

int WINAPI WinMain(HINSTANCE inst, HINSTANCE prev, LPWSTR cmdLine, int show)
{
    WSADATA wsa;
    HANDLE single;
    char result[300];
    WCHAR msg[600];
    int interactive, ok, tries;

    (void)inst; (void)prev; (void)show;
    while (*cmdLine == L' ') cmdLine++;

    if (_wcsnicmp(cmdLine, L"/version", 8) == 0) {
        MessageBox(NULL, L"ClockSync " CLOCKSYNC_VERSION_W L"\r\nGPLv3", TITLE, MB_OK | MB_ICONINFORMATION);
        return 0;
    }
    if (_wcsnicmp(cmdLine, L"/uninstall", 10) == 0) {
        uninstall(msg, 600);
        MessageBox(NULL, msg, TITLE, MB_OK | MB_ICONINFORMATION);
        return 0;
    }

    single = CreateMutex(NULL, FALSE, L"ClockSync.SingleInstance");
    if (single != NULL && GetLastError() == ERROR_ALREADY_EXISTS) { CloseHandle(single); return 0; }

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;
    load_settings();
    interactive = cmdLine[0] == L'\0' || _wcsnicmp(cmdLine, L"/install", 8) == 0;

    if (_wcsnicmp(cmdLine, L"/install", 8) == 0) {
        install(msg, 600);
        load_settings();
        MessageBox(NULL, msg, TITLE, MB_OK | MB_ICONINFORMATION);
    }

    if (_wcsnicmp(cmdLine, L"/boot", 5) == 0) {
        /* At boot Wi-Fi is often not up yet: retry for up to 3 minutes. The
           network-connect trigger catches anything later than that. */
        register_net_trigger();
        log_line("boot, version " CLOCKSYNC_VERSION);
        {
            /* every 5 s for the first 2 minutes, then every 15 s, up to 5 minutes */
            DWORD start = GetTickCount();
            for (tries = 1; ; tries++) {
                char note[64];
                DWORD elapsed;
                if (sync_once(result, sizeof(result))) break;
                log_line(result);
                elapsed = GetTickCount() - start;
                if (elapsed > 5 * 60 * 1000) { log_line("giving up until the network connects again"); break; }
                _snprintf(note, sizeof(note) - 1, "attempt %d failed, %lu s after boot", tries, (unsigned long)(elapsed / 1000));
                note[sizeof(note) - 1] = '\0';
                log_line(note);
                Sleep(elapsed < 2 * 60 * 1000 ? 5000 : 15000);
            }
        }
    } else {
        if (!interactive) {
            /* Network triggers: at most one sync per NET_TRIGGER_GAP_MIN. */
            u64 last = reg_get(L"LastSuccess"), now = now_ticks();
            if (last != 0 && now >= last && now - last < (u64)NET_TRIGGER_GAP_MIN * 60 * TICKS_PER_SECOND) {
                WSACleanup();
                if (single != NULL) CloseHandle(single);
                return 0;
            }
            log_line("network connected");
        }
        ok = sync_once(result, sizeof(result));
        if (!ok) log_line(result);
        if (cmdLine[0] == L'\0') {          /* tapped in File Explorer */
            WCHAR self[MAX_PATH];
            GetModuleFileName(NULL, self, MAX_PATH);
            if (!file_exists(LNK_APP) || _wcsicmp(self, INSTALL_EXE) != 0) {
                _snwprintf(msg, 599, L"%S\r\n\r\nInstall ClockSync so it sets the clock at every boot and whenever the network connects?", result);
                msg[599] = L'\0';
                if (MessageBox(NULL, msg, TITLE, MB_YESNO | MB_ICONQUESTION) == IDYES) {
                    install(msg, 600);
                    MessageBox(NULL, msg, TITLE, MB_OK | MB_ICONINFORMATION);
                }
            } else {
                _snwprintf(msg, 599, L"%S\r\n\r\nClockSync " CLOCKSYNC_VERSION_W L" is installed. Settings: %s\r\nTo remove it: ClockSync.exe /uninstall", result, INI_FILE);
                msg[599] = L'\0';
                MessageBox(NULL, msg, TITLE, MB_OK | MB_ICONINFORMATION);
            }
        }
    }

    WSACleanup();
    if (single != NULL) CloseHandle(single);
    return 0;
}
#endif /* !CLOCKSYNC_TEST */

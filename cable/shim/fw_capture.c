/*
 * Ap02 firmware-capture shim.
 *
 * Built into Ap02.Drv (build_fw_capture.py) and dropped into MPPS V18\Drives in place
 * of the genuine driver. MPPS decrypts, maps and calls it exactly like Ap02: every
 * AM_* call is forwarded unchanged to the genuine decrypted Ap02.dll, so MPPS and the
 * cable behave normally.
 *
 * When - and only when - AM_GetDevice reports a cable in BOOTLOADER mode (dev_type
 * 0xAA at +0x15), MPPS re-flashes the cable's application firmware. While that is
 * happening the shim copies the data of every bootloader write frame
 *      33 AH AL LH LL data[LH:LL]      (AH:AL = address relative to 0x1E00)
 * into a binary image laid out like cable/firmware/<name>_image_at_1E00.bin: physical flash
 * address == file offset, 0x0000-0x1DFF (the bootloader, never sent) filled with 0xFF.
 * Erase frames (32 AH AL) carry no data and are ignored. A cable in application mode
 * (0x55) never creates a file. The file is closed on AM_Reset / AM_CloseDev.
 *
 * Paths (under the user profile, so no admin rights are needed):
 *      %USERPROFILE%\mpps_shim\Ap02_real.dll          genuine driver (staged by the build)
 *      %USERPROFILE%\mpps_shim\firmware_at_1E00.bin   captured image (overwritten each capture)
 *
 * Init is lazy (first AM_* call), not in DllMain, to avoid loader-lock when MPPS's
 * manual mapper calls the entry point.
 */
#include <windows.h>

#define REAL_DLL  "%USERPROFILE%\\mpps_shim\\Ap02_real.dll"
#define OUT_FILE  "%USERPROFILE%\\mpps_shim\\firmware_at_1E00.bin"
#define APP_BASE  0x1E00u          /* physical address of frame address 0x0000 */
#define DEV_TYPE_OFFSET 0x15
#define BOOTLOADER 0xAA

typedef int  (__stdcall *t_GetDevice)(void *);
typedef int  (__stdcall *t_CloseDev)(void);
typedef int  (__stdcall *t_Read)(void *, unsigned long, unsigned long *);
typedef int  (__stdcall *t_Write)(void *, unsigned long, unsigned long *);
typedef void (__stdcall *t_GetQueue)(unsigned long *);
typedef void (__stdcall *t_SetTimeOuts)(unsigned long, unsigned long);
typedef void (__stdcall *t_SetBaud)(unsigned long);
typedef int  (__stdcall *t_SetChars)(unsigned char, unsigned char, unsigned char);
typedef void (__stdcall *t_SetLatencyTimer)(unsigned char);
typedef void (__stdcall *t_GetLatencyTimer)(unsigned char *);
typedef int  (__stdcall *t_GetVolts)(unsigned char *);
typedef int  (__stdcall *t_SetKeys)(unsigned short);
typedef int  (__stdcall *t_Reset)(void);
typedef int  (__stdcall *t_OpenCan)(unsigned, unsigned, unsigned, unsigned,
                                    unsigned, unsigned, unsigned, unsigned);

static struct {
    t_GetDevice       GetDevice;
    t_CloseDev        CloseDev;
    t_Read            Read;
    t_Write           Write;
    t_GetQueue        GetQueue;
    t_SetTimeOuts     SetTimeOuts;
    t_SetBaud         SetBaud;
    t_SetChars        SetChars;
    t_SetLatencyTimer SetLatencyTimer;
    t_GetLatencyTimer GetLatencyTimer;
    t_GetVolts        GetVolts;
    t_SetKeys         SetKeys;
    t_Reset           Reset;
    t_OpenCan         OpenCan;
} R;

static int    g_init = 0;
static HANDLE g_out  = INVALID_HANDLE_VALUE;   /* open only while capturing */

static void ensure_init(void) {
    char path[MAX_PATH];
    HMODULE real;
    if (g_init) return;
    g_init = 1;            /* the startup path is single-threaded through these */
    if (!ExpandEnvironmentStringsA(REAL_DLL, path, sizeof(path))) return;
    real = LoadLibraryA(path);
    if (!real) return;
    R.GetDevice       = (t_GetDevice)      GetProcAddress(real, "AM_GetDevice");
    R.CloseDev        = (t_CloseDev)       GetProcAddress(real, "AM_CloseDev");
    R.Read            = (t_Read)           GetProcAddress(real, "AM_Read");
    R.Write           = (t_Write)          GetProcAddress(real, "AM_Write");
    R.GetQueue        = (t_GetQueue)       GetProcAddress(real, "AM_GetQueue");
    R.SetTimeOuts     = (t_SetTimeOuts)    GetProcAddress(real, "AM_SetTimeOuts");
    R.SetBaud         = (t_SetBaud)        GetProcAddress(real, "AM_SetBaud");
    R.SetChars        = (t_SetChars)       GetProcAddress(real, "AM_SetChars");
    R.SetLatencyTimer = (t_SetLatencyTimer)GetProcAddress(real, "AM_SetLatencyTimer");
    R.GetLatencyTimer = (t_GetLatencyTimer)GetProcAddress(real, "AM_GetLatencyTimer");
    R.GetVolts        = (t_GetVolts)       GetProcAddress(real, "AM_GetVolts");
    R.SetKeys         = (t_SetKeys)        GetProcAddress(real, "AM_SetKeys");
    R.Reset           = (t_Reset)          GetProcAddress(real, "AM_Reset");
    R.OpenCan         = (t_OpenCan)        GetProcAddress(real, "AM_OpenCan");
}

/* ---- capture file ---- */
/* Append n bytes of 0xFF (erased flash) at the current file position. */
static void write_ff(DWORD n) {
    static unsigned char block[512];
    static int ready = 0;
    DWORD w, chunk;
    if (!ready) {
        DWORD i;
        for (i = 0; i < sizeof(block); i++) block[i] = 0xFF;
        ready = 1;
    }
    while (n) {
        chunk = n < sizeof(block) ? n : (DWORD)sizeof(block);
        WriteFile(g_out, block, chunk, &w, 0);
        n -= chunk;
    }
}

static void capture_start(void) {
    char path[MAX_PATH];
    if (g_out != INVALID_HANDLE_VALUE) return;
    if (!ExpandEnvironmentStringsA(OUT_FILE, path, sizeof(path))) return;
    g_out = CreateFileA(path, GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS,
                        FILE_ATTRIBUTE_NORMAL, 0);
    if (g_out != INVALID_HANDLE_VALUE) write_ff(APP_BASE);   /* bootloader area */
}

static void capture_stop(void) {
    if (g_out == INVALID_HANDLE_VALUE) return;
    CloseHandle(g_out);
    g_out = INVALID_HANDLE_VALUE;
}

/* Store `n` bytes at physical address `addr`, 0xFF-padding any gap before it. */
static void capture_write(DWORD addr, const unsigned char *data, DWORD n) {
    DWORD size, w;
    size = GetFileSize(g_out, 0);
    if (size == INVALID_FILE_SIZE) return;
    if (addr > size) {
        SetFilePointer(g_out, 0, 0, FILE_END);
        write_ff(addr - size);
    }
    SetFilePointer(g_out, (LONG)addr, 0, FILE_BEGIN);
    WriteFile(g_out, data, n, &w, 0);
}

/* ---- the 14 exported AM_* (shim.def maps them to undecorated names) ---- */

__stdcall int AM_GetDevice(void *out) {
    int r;
    ensure_init();
    r = R.GetDevice ? R.GetDevice(out) : 0;
    if (r && out && ((unsigned char *)out)[DEV_TYPE_OFFSET] == BOOTLOADER)
        capture_start();      /* MPPS will now re-flash the application */
    else
        capture_stop();       /* application mode (or no cable): never capture */
    return r;
}

__stdcall int AM_Write(void *buf, unsigned long len, unsigned long *written) {
    const unsigned char *b = (const unsigned char *)buf;
    ensure_init();
    if (g_out != INVALID_HANDLE_VALUE && b && len >= 5 && b[0] == 0x33) {
        DWORD addr = ((DWORD)b[1] << 8) | b[2];
        DWORD n    = ((DWORD)b[3] << 8) | b[4];
        if (5 + n <= len)
            capture_write(APP_BASE + addr, b + 5, n);
    }
    return R.Write ? R.Write(buf, len, written) : 0;
}

__stdcall int AM_Reset(void) {
    ensure_init();
    capture_stop();           /* in bootloader mode this reboots into the new app */
    return R.Reset ? R.Reset() : 0;
}

__stdcall int AM_CloseDev(void) {
    ensure_init();
    capture_stop();
    return R.CloseDev ? R.CloseDev() : 0;
}

/* ---- plain pass-throughs ---- */
__stdcall int AM_Read(void *buf, unsigned long len, unsigned long *rd) {
    ensure_init(); return R.Read ? R.Read(buf, len, rd) : 0;
}
__stdcall void AM_GetQueue(unsigned long *count) {
    ensure_init(); if (R.GetQueue) R.GetQueue(count);
}
__stdcall void AM_SetTimeOuts(unsigned long rd, unsigned long wr) {
    ensure_init(); if (R.SetTimeOuts) R.SetTimeOuts(rd, wr);
}
__stdcall void AM_SetBaud(unsigned long baud) {
    ensure_init(); if (R.SetBaud) R.SetBaud(baud);
}
__stdcall int AM_SetChars(unsigned char d, unsigned char p, unsigned char s) {
    ensure_init(); return R.SetChars ? R.SetChars(d, p, s) : 0;
}
__stdcall void AM_SetLatencyTimer(unsigned char ms) {
    ensure_init(); if (R.SetLatencyTimer) R.SetLatencyTimer(ms);
}
__stdcall void AM_GetLatencyTimer(unsigned char *out) {
    ensure_init(); if (R.GetLatencyTimer) R.GetLatencyTimer(out);
}
__stdcall int AM_GetVolts(unsigned char *out) {
    ensure_init(); return R.GetVolts ? R.GetVolts(out) : 0;
}
__stdcall int AM_SetKeys(unsigned short keys) {
    ensure_init(); return R.SetKeys ? R.SetKeys(keys) : 0;
}
__stdcall int AM_OpenCan(unsigned a, unsigned b, unsigned c, unsigned d,
                         unsigned e, unsigned f, unsigned g, unsigned h) {
    ensure_init(); return R.OpenCan ? R.OpenCan(a, b, c, d, e, f, g, h) : 0;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID res) {
    (void)h; (void)reason; (void)res;
    return TRUE;              /* init is lazy, in ensure_init() */
}

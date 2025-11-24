#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <wchar.h>
#include <stdio.h>

#ifndef PROCESS_QUERY_LIMITED_INFORMATION
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000
#endif
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "advapi32.lib")

typedef struct Process {
    DWORD   pid;
    DWORD   parentPid;
    wchar_t name[64];
    double  cpu;
    DWORD64 privateKB;
    DWORD64 wsKB;
    double  ioRateKBps;        // I/O Total Rate (KB/s)
    wchar_t user[128];
    struct Process* child;
    struct Process* next;
} Process;

// Lấy username
void GetUsername(DWORD pid, wchar_t* buf, size_t size) {
    wcscpy_s(buf, size, L"?");
    if (pid <= 4) { wcscpy_s(buf, size, L"NT AUTHORITY\\SYSTEM"); return; }

    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProc) return;

    HANDLE hToken = NULL;
    if (OpenProcessToken(hProc, TOKEN_QUERY, &hToken)) {
        DWORD len = 0;
        GetTokenInformation(hToken, TokenUser, NULL, 0, &len);
        if (len) {
            PTOKEN_USER ptu = (PTOKEN_USER)malloc(len);
            if (GetTokenInformation(hToken, TokenUser, ptu, len, &len)) {
                wchar_t name[64] = { 0 }, domain[64] = { 0 };
                DWORD nsz = 64, dsz = 64;
                SID_NAME_USE use;
                if (LookupAccountSidW(NULL, ptu->User.Sid, name, &nsz, domain, &dsz, &use)) {
                    swprintf_s(buf, size, L"%s\\%s", domain, name);
                }
            }
            free(ptu);
        }
        CloseHandle(hToken);
    }
    CloseHandle(hProc);
}

// Lấy CPU time
ULONGLONG GetCpuTime(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return 0;
    FILETIME c, e, k, u;
    if (GetProcessTimes(h, &c, &e, &k, &u)) {
        ULARGE_INTEGER kt = { k.dwLowDateTime, k.dwHighDateTime };
        ULARGE_INTEGER ut = { u.dwLowDateTime, u.dwHighDateTime };
        CloseHandle(h);
        return kt.QuadPart + ut.QuadPart;
    }
    CloseHandle(h);
    return 0;
}

// Lấy I/O (Read + Write) bytes
void GetIOBytes(DWORD pid, DWORD64* readKB, DWORD64* writeKB) {
    *readKB = *writeKB = 0;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return;
    IO_COUNTERS io;
    if (GetProcessIoCounters(h, &io)) {
        *readKB = io.ReadTransferCount / 1024;
        *writeKB = io.WriteTransferCount / 1024;
    }
    CloseHandle(h);
}

// In cây + I/O Rate
void Print(Process* p, const wchar_t* prefix, BOOL isLast) {
    if (!p) return;

    wprintf(L"%s", prefix);
    wprintf(L"%-36s", p->name);
    wprintf(L" %7lu  ", p->pid);
    wprintf(L"%5.1f%%  ", p->cpu);

    // I/O Total Rate
    if (p->ioRateKBps >= 1024)
        wprintf(L"%6.1f MB/s  ", p->ioRateKBps / 1024.0);
    else if (p->ioRateKBps > 0)
        wprintf(L"%6.1f KB/s  ", p->ioRateKBps);
    else
        wprintf(L"       -     ");

    // Private Bytes
    if (p->privateKB >= 1048576) wprintf(L"%6llu MB  ", p->privateKB / 1048576);
    else if (p->privateKB > 0)   wprintf(L"%6llu KB  ", p->privateKB / 1024);
    else                         wprintf(L"   N/A   ");

    // Working Set
    if (p->wsKB >= 1048576)      wprintf(L"%6llu MB  ", p->wsKB / 1048576);
    else if (p->wsKB > 0)        wprintf(L"%6llu KB  ", p->wsKB / 1024);
    else                         wprintf(L"   N/A   ");

    wprintf(L" %s\n", p->user);

    wchar_t nextPrefix[512];
    swprintf_s(nextPrefix, 512, L"%s%s", prefix, isLast ? L"   " : L"│  ");

    int total = 0;
    Process* t = p->child;
    while (t) { total++; t = t->next; }

    int idx = 0;
    t = p->child;
    while (t) {
        Print(t, nextPrefix, ++idx == total);
        t = t->next;
    }
}

int main() {
    SetConsoleOutputCP(CP_UTF8);
    wprintf(L"PROCESS TREE + I/O RATE + USERNAME \n\n");
    wprintf(L"Name                        PID    CPU    I/O Rate    Private    WS       User\n");
    wprintf(L"────────────────────────────────────────────────────────────────────────────────────\n");

    Process* list[4096] = { 0 };
    ULONGLONG oldCpu[4096] = { 0 };
    DWORD64 oldRead[4096] = { 0 }, oldWrite[4096] = { 0 };
    int n = 0;

    // Lần 1: Lấy info + CPU cũ + I/O cũ + username
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe = { sizeof(pe) };
    if (Process32FirstW(snap, &pe)) {
        do {
            Process* p = (Process*)calloc(1, sizeof(Process));
            p->pid = pe.th32ProcessID;
            p->parentPid = pe.th32ParentProcessID;
            wcsncpy_s(p->name, 64, pe.szExeFile, _TRUNCATE);
            GetUsername(p->pid, p->user, 128);
            oldCpu[n] = GetCpuTime(p->pid);
            GetIOBytes(p->pid, &oldRead[n], &oldWrite[n]);
            list[n++] = p;
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);

    Sleep(1000);

    // Lần 2: Tính CPU + I/O Rate + RAM
    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (Process32FirstW(snap, &pe)) {
        do {
            for (int i = 0; i < n; i++) {
                if (list[i]->pid == pe.th32ProcessID) {
                    ULONGLONG now = GetCpuTime(pe.th32ProcessID);
                    list[i]->cpu = (now - oldCpu[i]) / 100000.0;

                    DWORD64 r, w;
                    GetIOBytes(pe.th32ProcessID, &r, &w);
                    list[i]->ioRateKBps = (r - oldRead[i]) + (w - oldWrite[i]);

                    if (pe.th32ProcessID > 4) {
                        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                        if (h) {
                            PROCESS_MEMORY_COUNTERS_EX pmc = { sizeof(pmc) };
                            if (GetProcessMemoryInfo(h, (PPROCESS_MEMORY_COUNTERS)&pmc, sizeof(pmc))) {
                                list[i]->privateKB = pmc.PrivateUsage / 1024;
                                list[i]->wsKB = pmc.WorkingSetSize / 1024;
                            }
                            CloseHandle(h);
                        }
                    }
                    break;
                }
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);

    // Xây cây
    for (int i = 0; i < n; i++) {
        for (int j = 0; j < n; j++) {
            if (list[j]->pid == list[i]->parentPid) {
                list[i]->next = list[j]->child;
                list[j]->child = list[i];
                break;
            }
        }
    }

    // In từ gốc
    for (int i = 0; i < n; i++) {
        BOOL hasParent = FALSE;
        for (int j = 0; j < n; j++) {
            if (list[j]->pid == list[i]->parentPid && list[i]->parentPid != 0) {
                hasParent = TRUE; break;
            }
        }
        if (!hasParent && list[i]->pid != 0) {
            Print(list[i], L"", TRUE);
        }
    }
    _getch();
    return 0;
}
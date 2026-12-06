#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

typedef struct window_search {
    DWORD process_id;
    const char *document_name;
    HWND result;
} window_search;

static BOOL CALLBACK find_document_window(HWND hwnd, LPARAM parameter) {
    window_search *search = (window_search *)parameter;
    DWORD process_id = 0;
    char title[1024];
    GetWindowThreadProcessId(hwnd, &process_id);
    if (process_id != search->process_id || !IsWindowVisible(hwnd)) return TRUE;
    if (GetWindowTextA(hwnd, title, (int)sizeof(title)) <= 0) return TRUE;
    if (strstr(title, search->document_name) == NULL) return TRUE;
    search->result = hwnd;
    return FALSE;
}

int main(int argc, char **argv) {
    STARTUPINFOA startup;
    PROCESS_INFORMATION process;
    window_search search;
    char command_line[32768];
    const char *document_name;
    DWORD wait_result, exit_code = 1;
    unsigned int attempt;

    if (argc != 3 || argv[1][0] == '\0' || argv[2][0] == '\0') {
        fprintf(stderr, "Usage: real-app-window-smoke.exe <application> <document>\n");
        return 2;
    }
    document_name = strrchr(argv[2], '\\');
    document_name = document_name ? document_name + 1 : argv[2];
    if (document_name[0] == '\0') return 2;

    if (snprintf(command_line, sizeof(command_line), "\"%s\" -multiInst -nosession \"%s\"", argv[1], argv[2]) < 0) {
        fprintf(stderr, "Could not construct application command line\n");
        return 2;
    }
    command_line[sizeof(command_line) - 1] = '\0';
    ZeroMemory(&startup, sizeof(startup));
    ZeroMemory(&process, sizeof(process));
    startup.cb = sizeof(startup);

    if (!CreateProcessA(argv[1], command_line, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &process)) {
        fprintf(stderr, "CreateProcessA failed: %lu\n", GetLastError());
        return 1;
    }
    search.process_id = process.dwProcessId;
    search.document_name = document_name;
    search.result = NULL;
    (void)WaitForInputIdle(process.hProcess, 15000);
    for (attempt = 0; attempt < 80; ++attempt) {
        search.result = NULL;
        EnumWindows(find_document_window, (LPARAM)&search);
        if (search.result != NULL) break;
        if (WaitForSingleObject(process.hProcess, 0) == WAIT_OBJECT_0) break;
        Sleep(250);
    }
    if (search.result == NULL) {
        fprintf(stderr, "No visible application window containing the document name was found\n");
        TerminateProcess(process.hProcess, 1);
        WaitForSingleObject(process.hProcess, 5000);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        return 1;
    }
    {
        DWORD_PTR message_result = 0;
        if (!SendMessageTimeoutA(search.result, WM_CLOSE, 0, 0, SMTO_ABORTIFHUNG | SMTO_BLOCK, 5000, &message_result)) {
            fprintf(stderr, "Application window did not accept WM_CLOSE: %lu\n", GetLastError());
            TerminateProcess(process.hProcess, 1);
            WaitForSingleObject(process.hProcess, 5000);
            CloseHandle(process.hThread);
            CloseHandle(process.hProcess);
            return 1;
        }
    }
    wait_result = WaitForSingleObject(process.hProcess, 15000);
    if (wait_result != WAIT_OBJECT_0 || !GetExitCodeProcess(process.hProcess, &exit_code) || exit_code != 0) {
        fprintf(stderr, "Application did not close cleanly (wait=%lu, exit=%lu)\n", wait_result, exit_code);
        TerminateProcess(process.hProcess, 1);
        WaitForSingleObject(process.hProcess, 5000);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        return 1;
    }
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    printf("NEXAOS_REAL_APP_WINDOW_OK: application opened a document window and closed cleanly\n");
    return 0;
}

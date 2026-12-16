#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

typedef struct keepass_window_search {
    DWORD process_id;
    HWND result;
    unsigned int visible_window_count;
    unsigned int titled_window_count;
    BOOL diagnostic;
} keepass_window_search;

static BOOL CALLBACK find_keepass_window(HWND hwnd, LPARAM parameter) {
    keepass_window_search *search = (keepass_window_search *)parameter;
    DWORD process_id = 0;
    char title[1024];
    char class_name[256];
    int title_length;

    GetWindowThreadProcessId(hwnd, &process_id);
    if (process_id != search->process_id || !IsWindowVisible(hwnd)) return TRUE;
    search->visible_window_count++;
    title[0] = '\0';
    class_name[0] = '\0';
    title_length = GetWindowTextA(hwnd, title, (int)sizeof(title));
    (void)GetClassNameA(hwnd, class_name, (int)sizeof(class_name));
    if (title_length > 0) search->titled_window_count++;
    if (search->diagnostic) {
        fprintf(stderr, "KeePass window diagnostic: hwnd=%p class='%s' title='%s'\n",
                (void *)hwnd, class_name, title);
    }
    if (title_length <= 0 || strstr(title, "KeePass") == NULL) return TRUE;
    search->result = hwnd;
    return FALSE;
}

static void stop_process(PROCESS_INFORMATION *process) {
    if (process->hProcess != NULL) {
        if (WaitForSingleObject(process->hProcess, 0) != WAIT_OBJECT_0) {
            TerminateProcess(process->hProcess, 1);
            WaitForSingleObject(process->hProcess, 5000);
        }
    }
    if (process->hThread != NULL) CloseHandle(process->hThread);
    if (process->hProcess != NULL) CloseHandle(process->hProcess);
    ZeroMemory(process, sizeof(*process));
}

static int send_exit_all(const char *application_path) {
    STARTUPINFOA startup;
    PROCESS_INFORMATION process;
    char command_line[32768];
    int length;

    ZeroMemory(&startup, sizeof(startup));
    ZeroMemory(&process, sizeof(process));
    startup.cb = sizeof(startup);
    length = snprintf(command_line, sizeof(command_line), "\"%s\" --exit-all", application_path);
    if (length < 0 || (size_t)length >= sizeof(command_line)) return 0;
    if (!CreateProcessA(application_path, command_line, NULL, NULL, FALSE, 0,
                        NULL, NULL, &startup, &process)) {
        return 0;
    }
    WaitForSingleObject(process.hProcess, 5000);
    stop_process(&process);
    return 1;
}

int main(int argc, char **argv) {
    static const char application_root[] =
        "C:\\NexaOSCompat\\real-apps\\keepass-2.62\\";
    STARTUPINFOA startup;
    PROCESS_INFORMATION process;
    keepass_window_search search;
    char command_line[32768];
    char application_directory[MAX_PATH];
    const char *basename;
    char *last_separator;
    int command_length;
    DWORD wait_result;
    DWORD exit_code = 1;
    unsigned int attempt;

    if (argc != 2 || argv[1][0] == '\0' ||
        strncmp(argv[1], application_root, sizeof(application_root) - 1) != 0 ||
        strstr(argv[1], "..") != NULL || strchr(argv[1], '"') != NULL) {
        fprintf(stderr, "Usage: dotnet-real-app-window-smoke.exe <fixed KeePass 2.62 path>\n");
        return 2;
    }
    basename = strrchr(argv[1], '\\');
    basename = basename ? basename + 1 : argv[1];
    if (strcmp(basename, "KeePass.exe") != 0) {
        fprintf(stderr, "Only the pinned KeePass.exe application may be launched\n");
        return 2;
    }

    if (strlen(argv[1]) >= sizeof(application_directory)) {
        fprintf(stderr, "KeePass application path is too long\n");
        return 2;
    }
    strcpy(application_directory, argv[1]);
    last_separator = strrchr(application_directory, '\\');
    if (last_separator == NULL) return 2;
    *last_separator = '\0';

    command_length = snprintf(command_line, sizeof(command_line), "\"%s\"", argv[1]);
    if (command_length < 0 || (size_t)command_length >= sizeof(command_line)) {
        fprintf(stderr, "Could not construct the fixed KeePass command line\n");
        return 2;
    }

    ZeroMemory(&startup, sizeof(startup));
    ZeroMemory(&process, sizeof(process));
    startup.cb = sizeof(startup);
    if (!CreateProcessA(argv[1], command_line, NULL, NULL, FALSE, 0,
                        NULL, application_directory, &startup, &process)) {
        fprintf(stderr, "KeePass CreateProcessA failed: %lu\n", GetLastError());
        return 1;
    }

    search.process_id = process.dwProcessId;
    search.result = NULL;
    search.visible_window_count = 0;
    search.titled_window_count = 0;
    search.diagnostic = FALSE;
    (void)WaitForInputIdle(process.hProcess, 20000);
    Sleep(2500);

    for (attempt = 0; attempt < 100; ++attempt) {
        search.result = NULL;
        EnumWindows(find_keepass_window, (LPARAM)&search);
        if (search.result != NULL) break;
        if (WaitForSingleObject(process.hProcess, 0) == WAIT_OBJECT_0) break;
        Sleep(250);
    }

    if (search.result == NULL) {
        DWORD process_wait = WaitForSingleObject(process.hProcess, 0);
        DWORD process_exit_code = STILL_ACTIVE;
        search.visible_window_count = 0;
        search.titled_window_count = 0;
        search.diagnostic = TRUE;
        (void)EnumWindows(find_keepass_window, (LPARAM)&search);
        if (process_wait == WAIT_OBJECT_0) {
            (void)GetExitCodeProcess(process.hProcess, &process_exit_code);
        }
        fprintf(stderr,
                "KeePass 2.62 did not create a visible main window "
                "(process wait=%lu, exit=%lu, visible windows=%u, titled windows=%u)\n",
                (unsigned long)process_wait, (unsigned long)process_exit_code,
                search.visible_window_count, search.titled_window_count);
        stop_process(&process);
        return 1;
    }
    {
        DWORD_PTR message_result = 0;
        if (!SendMessageTimeoutA(search.result, WM_CLOSE, 0, 0,
                                 SMTO_ABORTIFHUNG | SMTO_BLOCK, 5000, &message_result)) {
            fprintf(stderr, "KeePass main window did not accept WM_CLOSE: %lu\n", GetLastError());
            stop_process(&process);
            return 1;
        }
    }

    wait_result = WaitForSingleObject(process.hProcess, 10000);
    if (wait_result != WAIT_OBJECT_0) {
        /* KeePass officially supports --exit-all for closing its running instance. */
        (void)send_exit_all(argv[1]);
        wait_result = WaitForSingleObject(process.hProcess, 10000);
    }

    if (wait_result != WAIT_OBJECT_0 ||
        !GetExitCodeProcess(process.hProcess, &exit_code) || exit_code != 0) {
        fprintf(stderr, "KeePass did not close cleanly (wait=%lu, exit=%lu)\n",
                wait_result, exit_code);
        stop_process(&process);
        return 1;
    }

    stop_process(&process);
    printf("NEXAOS_DOTNET_REAL_APP_OK: KeePass 2.62 opened its WinForms main window and closed cleanly\n");
    return 0;
}

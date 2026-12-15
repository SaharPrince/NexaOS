#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0600
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

typedef struct window_search {
    DWORD process_id;
    DWORD owner_process_id;
    const char *window_text;
    const char *expected_process_path;
    BOOL match_any_title;
    BOOL reject_text_import_dialog;
    char matched_title[1024];
    HWND result;
} window_search;

static BOOL process_image_matches(DWORD process_id, const char *expected_path) {
    HANDLE process_handle;
    char image_path[MAX_PATH];
    DWORD image_path_length = (DWORD)sizeof(image_path);
    BOOL matches = FALSE;

    if (expected_path == NULL) return FALSE;
    process_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, process_id);
    if (process_handle == NULL) return FALSE;
    if (QueryFullProcessImageNameA(process_handle, 0, image_path, &image_path_length)) {
        matches = (lstrcmpiA(image_path, expected_path) == 0);
    }
    CloseHandle(process_handle);
    return matches;
}

static BOOL CALLBACK find_target_window(HWND hwnd, LPARAM parameter) {
    window_search *search = (window_search *)parameter;
    DWORD process_id = 0;
    char title[1024];

    GetWindowThreadProcessId(hwnd, &process_id);
    if (process_id == 0 || !IsWindowVisible(hwnd)) return TRUE;
    if (GetWindowTextA(hwnd, title, (int)sizeof(title)) <= 0) return TRUE;
    if (search->reject_text_import_dialog && strncmp(title, "Text Import - [", 15) == 0) return TRUE;
    if (!search->match_any_title && strstr(title, search->window_text) == NULL) return TRUE;
    if (process_id != search->process_id &&
        !process_image_matches(process_id, search->expected_process_path)) return TRUE;
    search->owner_process_id = process_id;
    lstrcpynA(search->matched_title, title, (int)sizeof(search->matched_title));
    search->result = hwnd;
    return FALSE;
}

static BOOL CALLBACK find_text_import_dialog(HWND hwnd, LPARAM parameter) {
    window_search *search = (window_search *)parameter;
    DWORD process_id = 0;
    char title[1024];

    GetWindowThreadProcessId(hwnd, &process_id);
    if (process_id == 0 || !IsWindowVisible(hwnd)) return TRUE;
    if (GetWindowTextA(hwnd, title, (int)sizeof(title)) <= 0) return TRUE;
    if (strncmp(title, "Text Import - [", 15) != 0 ||
        strstr(title, search->window_text) == NULL) return TRUE;
    if (process_id != search->process_id &&
        !process_image_matches(process_id, search->expected_process_path)) return TRUE;
    search->owner_process_id = process_id;
    lstrcpynA(search->matched_title, title, (int)sizeof(search->matched_title));
    search->result = hwnd;
    return FALSE;
}

typedef struct window_diagnostic {
    const char *stage;
    unsigned int count;
} window_diagnostic;

static void read_process_image(DWORD process_id, char *path, DWORD path_size) {
    HANDLE process_handle;
    DWORD path_length = path_size;
    if (path_size == 0) return;
    path[0] = '\0';
    process_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, process_id);
    if (process_handle == NULL) return;
    if (!QueryFullProcessImageNameA(process_handle, 0, path, &path_length)) {
        path[0] = '\0';
    }
    CloseHandle(process_handle);
}

static BOOL CALLBACK report_child_window(HWND hwnd, LPARAM parameter) {
    window_diagnostic *diagnostic = (window_diagnostic *)parameter;
    DWORD process_id = 0;
    char title[256];
    char class_name[128];
    int title_length;
    int class_length;

    if (diagnostic->count >= 96U) return FALSE;
    ZeroMemory(title, sizeof(title));
    ZeroMemory(class_name, sizeof(class_name));
    GetWindowThreadProcessId(hwnd, &process_id);
    if (process_id == 0) return TRUE;
    title_length = GetWindowTextA(hwnd, title, (int)sizeof(title));
    class_length = GetClassNameA(hwnd, class_name, (int)sizeof(class_name));
    fprintf(stderr,
            "CHILD_WINDOW_DIAGNOSTIC stage=%s hwnd=%p pid=%lu visible=%u class_len=%d class=\"%s\" title_len=%d title=\"%s\" style=0x%llx exstyle=0x%llx\n",
            diagnostic->stage ? diagnostic->stage : "unspecified",
            (void *)hwnd, (unsigned long)process_id,
            (unsigned int)(IsWindowVisible(hwnd) ? 1U : 0U),
            class_length, class_name, title_length, title,
            (unsigned long long)(ULONG_PTR)GetWindowLongPtrA(hwnd, GWL_STYLE),
            (unsigned long long)(ULONG_PTR)GetWindowLongPtrA(hwnd, GWL_EXSTYLE));
    diagnostic->count++;
    return diagnostic->count < 96U;
}

static BOOL CALLBACK report_all_windows(HWND hwnd, LPARAM parameter) {
    window_diagnostic *diagnostic = (window_diagnostic *)parameter;
    DWORD process_id = 0;
    char title[512];
    char class_name[128];
    char image_path[MAX_PATH];
    HWND owner = GetWindow(hwnd, GW_OWNER);
    int title_length;
    int class_length;

    ZeroMemory(title, sizeof(title));
    ZeroMemory(class_name, sizeof(class_name));
    GetWindowThreadProcessId(hwnd, &process_id);
    if (process_id == 0) return TRUE;
    title_length = GetWindowTextA(hwnd, title, (int)sizeof(title));
    class_length = GetClassNameA(hwnd, class_name, (int)sizeof(class_name));
    read_process_image(process_id, image_path, (DWORD)sizeof(image_path));
    fprintf(stderr,
            "WINDOW_DIAGNOSTIC stage=%s hwnd=%p owner=%p pid=%lu image=\"%s\" visible=%u class_len=%d class=\"%s\" title_len=%d title=\"%s\" style=0x%llx exstyle=0x%llx\n",
            diagnostic->stage ? diagnostic->stage : "unspecified",
            (void *)hwnd, (void *)owner, (unsigned long)process_id,
            image_path, (unsigned int)(IsWindowVisible(hwnd) ? 1U : 0U),
            class_length, class_name, title_length, title,
            (unsigned long long)(ULONG_PTR)GetWindowLongPtrA(hwnd, GWL_STYLE),
            (unsigned long long)(ULONG_PTR)GetWindowLongPtrA(hwnd, GWL_EXSTYLE));
    diagnostic->count++;
    if (diagnostic->count < 96U) {
        EnumChildWindows(hwnd, report_child_window, (LPARAM)diagnostic);
    }
    return diagnostic->count < 96U;
}

static void report_window_snapshot(const char *stage, HWND relevant_window) {
    HWND foreground = GetForegroundWindow();
    DWORD foreground_pid = 0;
    window_diagnostic diagnostic;

    if (foreground != NULL) GetWindowThreadProcessId(foreground, &foreground_pid);
    fprintf(stderr,
            "FOREGROUND_DIAGNOSTIC stage=%s foreground=%p foreground_pid=%lu relevant=%p relevant_is_window=%u relevant_visible=%u\n",
            stage ? stage : "unspecified", (void *)foreground,
            (unsigned long)foreground_pid, (void *)relevant_window,
            (unsigned int)(relevant_window != NULL && IsWindow(relevant_window) ? 1U : 0U),
            (unsigned int)(relevant_window != NULL && IsWindowVisible(relevant_window) ? 1U : 0U));
    diagnostic.stage = stage;
    diagnostic.count = 0;
    EnumWindows(report_all_windows, (LPARAM)&diagnostic);
    fprintf(stderr, "WINDOW_DIAGNOSTIC stage=%s top_level_window_count=%u\n",
            stage ? stage : "unspecified", diagnostic.count);
}

typedef struct process_command_line_unicode_string {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} process_command_line_unicode_string;

typedef LONG (WINAPI *nt_query_information_process_fn)(
    HANDLE, ULONG, PVOID, ULONG, PULONG
);

typedef struct tracked_process_diagnostic {
    DWORD process_id;
    DWORD parent_process_id;
    HANDLE process_handle;
    BOOL present_in_snapshot;
    char image_path[MAX_PATH];
    char role[64];
} tracked_process_diagnostic;

#define PROCESS_COMMAND_LINE_INFORMATION_CLASS 60U
#define MAX_TRACKED_DIAGNOSTIC_PROCESSES 32U
#define MAX_DIAGNOSTIC_COMMAND_LINE_BYTES 131072U

static tracked_process_diagnostic tracked_processes[MAX_TRACKED_DIAGNOSTIC_PROCESSES];
static unsigned int tracked_process_count = 0;

static BOOL query_process_command_line(
    HANDLE process_handle, char *output, DWORD output_size, ULONG *status_out
) {
    HMODULE ntdll;
    nt_query_information_process_fn query_information_process;
    ULONG required_size = 0;
    ULONG returned_size = 0;
    ULONG status;
    BYTE *buffer;
    process_command_line_unicode_string *command_line;
    uintptr_t buffer_start;
    uintptr_t buffer_end;
    uintptr_t string_start;
    int character_count;
    int converted;
    DWORD index;

    if (output == NULL || output_size < 2U || status_out == NULL) return FALSE;
    output[0] = '\0';
    *status_out = 0xc000000dUL;

    ntdll = GetModuleHandleA("ntdll.dll");
    if (ntdll == NULL) {
        *status_out = 0xc0000135UL;
        return FALSE;
    }
    query_information_process = (nt_query_information_process_fn)
        GetProcAddress(ntdll, "NtQueryInformationProcess");
    if (query_information_process == NULL) {
        *status_out = 0xc0000139UL;
        return FALSE;
    }

    /*
     * ProcessCommandLineInformation (60) is queried dynamically because
     * NtQueryInformationProcess is an internal API. Failure is diagnostic
     * only: it must never change the application-window test result.
     */
    status = (ULONG)query_information_process(
        process_handle, PROCESS_COMMAND_LINE_INFORMATION_CLASS,
        NULL, 0, &required_size
    );
    if (required_size < sizeof(process_command_line_unicode_string) ||
        required_size > MAX_DIAGNOSTIC_COMMAND_LINE_BYTES) {
        *status_out = status;
        return FALSE;
    }

    buffer = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, required_size);
    if (buffer == NULL) {
        *status_out = 0xc0000017UL;
        return FALSE;
    }
    status = (ULONG)query_information_process(
        process_handle, PROCESS_COMMAND_LINE_INFORMATION_CLASS,
        buffer, required_size, &returned_size
    );
    *status_out = status;
    if ((LONG)status < 0) {
        HeapFree(GetProcessHeap(), 0, buffer);
        return FALSE;
    }

    command_line = (process_command_line_unicode_string *)buffer;
    buffer_start = (uintptr_t)buffer;
    buffer_end = buffer_start + required_size;
    string_start = (uintptr_t)command_line->Buffer;
    if (command_line->Buffer == NULL ||
        command_line->Length > command_line->MaximumLength ||
        (command_line->Length % sizeof(WCHAR)) != 0 ||
        string_start < buffer_start || string_start > buffer_end ||
        (uintptr_t)command_line->Length > buffer_end - string_start) {
        *status_out = 0xc000000dUL;
        HeapFree(GetProcessHeap(), 0, buffer);
        return FALSE;
    }

    character_count = (int)(command_line->Length / sizeof(WCHAR));
    converted = WideCharToMultiByte(
        CP_UTF8, 0, command_line->Buffer, character_count,
        output, (int)(output_size - 1U), NULL, NULL
    );
    if (converted < 0 || (converted == 0 && character_count != 0)) {
        *status_out = GetLastError();
        HeapFree(GetProcessHeap(), 0, buffer);
        return FALSE;
    }
    output[converted] = '\0';

    /* Keep every process record on one bounded log line. */
    for (index = 0; index < (DWORD)converted; ++index) {
        unsigned char value = (unsigned char)output[index];
        if (value < 0x20U || value == 0x7fU) output[index] = ' ';
    }
    HeapFree(GetProcessHeap(), 0, buffer);
    return TRUE;
}

static void classify_process_role(const char *command_line, char *role, DWORD role_size) {
    const char *type;
    const char *end;
    size_t length;

    if (role == NULL || role_size == 0) return;
    lstrcpynA(role, "unknown", (int)role_size);
    if (command_line == NULL || command_line[0] == '\0') return;

    type = strstr(command_line, "--type=");
    if (type == NULL) {
        lstrcpynA(role, "browser", (int)role_size);
        return;
    }
    type += 7;
    end = type;
    while (*end != '\0' && *end != ' ' && *end != '\t' && *end != '"' && *end != '\'') {
        ++end;
    }
    length = (size_t)(end - type);
    if (length == 0) return;
    if (length >= role_size) length = role_size - 1U;
    memcpy(role, type, length);
    role[length] = '\0';
}

static tracked_process_diagnostic *find_tracked_process(DWORD process_id) {
    unsigned int index;
    for (index = 0; index < tracked_process_count; ++index) {
        if (tracked_processes[index].process_id == process_id) return &tracked_processes[index];
    }
    return NULL;
}

static void close_tracked_process_handles(void) {
    unsigned int index;
    for (index = 0; index < tracked_process_count; ++index) {
        if (tracked_processes[index].process_handle != NULL) {
            CloseHandle(tracked_processes[index].process_handle);
            tracked_processes[index].process_handle = NULL;
        }
    }
}

static void report_matching_processes(
    const char *expected_process_path, const char *stage, DWORD elapsed_ms
) {
    HANDLE snapshot;
    PROCESSENTRY32 entry;
    const char *expected_basename;
    const char *separator;
    unsigned int current_count = 0;
    unsigned int index;

    if (expected_process_path == NULL || expected_process_path[0] == '\0') return;
    separator = strrchr(expected_process_path, '\\');
    expected_basename = separator ? separator + 1 : expected_process_path;

    for (index = 0; index < tracked_process_count; ++index) {
        tracked_processes[index].present_in_snapshot = FALSE;
    }

    snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "PROCESS_DIAGNOSTIC stage=%s elapsed_ms=%lu snapshot_failed=%lu\n",
                stage ? stage : "unspecified", (unsigned long)elapsed_ms,
                (unsigned long)GetLastError());
        return;
    }

    ZeroMemory(&entry, sizeof(entry));
    entry.dwSize = sizeof(entry);
    if (Process32First(snapshot, &entry)) {
        do {
            tracked_process_diagnostic *tracked;
            char image_path[MAX_PATH];
            char command_line[MAX_DIAGNOSTIC_COMMAND_LINE_BYTES];
            ULONG command_line_status = 0;

            if (lstrcmpiA(entry.szExeFile, expected_basename) != 0) continue;
            read_process_image(entry.th32ProcessID, image_path, (DWORD)sizeof(image_path));
            if (image_path[0] != '\0' && lstrcmpiA(image_path, expected_process_path) != 0) continue;

            current_count++;
            tracked = find_tracked_process(entry.th32ProcessID);
            if (tracked == NULL) {
                BOOL command_line_available = FALSE;
                if (tracked_process_count >= MAX_TRACKED_DIAGNOSTIC_PROCESSES) {
                    fprintf(stderr,
                            "PROCESS_DIAGNOSTIC stage=%s process_tracking_cap_reached=%u\n",
                            stage ? stage : "unspecified", MAX_TRACKED_DIAGNOSTIC_PROCESSES);
                    continue;
                }
                tracked = &tracked_processes[tracked_process_count++];
                ZeroMemory(tracked, sizeof(*tracked));
                tracked->process_id = entry.th32ProcessID;
                tracked->parent_process_id = entry.th32ParentProcessID;
                lstrcpynA(tracked->image_path,
                          image_path[0] ? image_path : "(unavailable)",
                          (int)sizeof(tracked->image_path));
                lstrcpynA(tracked->role, "unknown", (int)sizeof(tracked->role));
                tracked->process_handle = OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                    FALSE, entry.th32ProcessID
                );
                if (tracked->process_handle != NULL) {
                    command_line_available = query_process_command_line(
                        tracked->process_handle, command_line,
                        (DWORD)sizeof(command_line), &command_line_status
                    );
                    if (command_line_available) {
                        classify_process_role(command_line, tracked->role,
                                              (DWORD)sizeof(tracked->role));
                        fprintf(stderr,
                                "PROCESS_COMMAND_LINE_DIAGNOSTIC stage=%s pid=%lu role=%s status=available command_line=%s\n",
                                stage ? stage : "unspecified",
                                (unsigned long)entry.th32ProcessID,
                                tracked->role, command_line);
                    } else {
                        fprintf(stderr,
                                "PROCESS_COMMAND_LINE_DIAGNOSTIC stage=%s pid=%lu role=unknown status=unavailable ntstatus=0x%08lx\n",
                                stage ? stage : "unspecified",
                                (unsigned long)entry.th32ProcessID,
                                (unsigned long)command_line_status);
                    }
                } else {
                    fprintf(stderr,
                            "PROCESS_COMMAND_LINE_DIAGNOSTIC stage=%s pid=%lu role=unknown status=process_open_failed winerr=%lu\n",
                            stage ? stage : "unspecified",
                            (unsigned long)entry.th32ProcessID,
                            (unsigned long)GetLastError());
                }
            }
            tracked->present_in_snapshot = TRUE;
            tracked->parent_process_id = entry.th32ParentProcessID;
        } while (Process32Next(snapshot, &entry));
    }
    CloseHandle(snapshot);

    fprintf(stderr,
            "PROCESS_SNAPSHOT_DIAGNOSTIC stage=%s elapsed_ms=%lu matching_processes=%u tracked_processes=%u\n",
            stage ? stage : "unspecified", (unsigned long)elapsed_ms,
            current_count, tracked_process_count);

    for (index = 0; index < tracked_process_count; ++index) {
        tracked_process_diagnostic *tracked = &tracked_processes[index];
        DWORD wait_state = WAIT_FAILED;
        DWORD exit_code = STILL_ACTIVE;
        BOOL exit_code_available = FALSE;
        const char *state = "unavailable";

        if (tracked->process_handle != NULL) {
            wait_state = WaitForSingleObject(tracked->process_handle, 0);
            exit_code_available = GetExitCodeProcess(tracked->process_handle, &exit_code);
            if (wait_state == WAIT_TIMEOUT) state = "running";
            else if (wait_state == WAIT_OBJECT_0) state = "exited";
        }
        fprintf(stderr,
                "PROCESS_LIFECYCLE_DIAGNOSTIC stage=%s elapsed_ms=%lu pid=%lu parent_pid=%lu present_in_snapshot=%u state=%s wait_state=%lu exit_code=%s%lu role=%s image_path=\"%s\"\n",
                stage ? stage : "unspecified", (unsigned long)elapsed_ms,
                (unsigned long)tracked->process_id,
                (unsigned long)tracked->parent_process_id,
                (unsigned int)(tracked->present_in_snapshot ? 1U : 0U),
                state, (unsigned long)wait_state,
                exit_code_available ? "" : "unavailable/",
                (unsigned long)exit_code,
                tracked->role, tracked->image_path);
    }
}

static void report_window_failure(
    HANDLE launched_process, DWORD launched_pid,
    const char *expected_process_path, const char *expected_title
) {
    DWORD exit_code = STILL_ACTIVE;
    DWORD wait_state = WaitForSingleObject(launched_process, 0);

    (void)GetExitCodeProcess(launched_process, &exit_code);
    fprintf(stderr,
            "APP_DIAGNOSTIC launched_pid=%lu wait_state=%lu exit_code=%lu expected_image=\"%s\" expected_title=\"%s\"\n",
            (unsigned long)launched_pid, (unsigned long)wait_state,
            (unsigned long)exit_code,
            expected_process_path ? expected_process_path : "(launcher)",
            expected_title ? expected_title : "(any non-empty title)");
    report_matching_processes(expected_process_path, "failure", 0U);
    report_window_snapshot("failure", NULL);
    close_tracked_process_handles();
}

static void report_vscode_ab_checkpoints(
    const char *expected_process_path, DWORD started_at, unsigned int *next_checkpoint
) {
    static const DWORD checkpoints_ms[] = {5000U, 10000U, 16000U, 25000U, 40000U, 50000U};
    static const char *checkpoint_names[] = {
        "vscode_ab_5s", "vscode_ab_10s", "vscode_ab_16s",
        "vscode_ab_25s", "vscode_ab_40s", "vscode_ab_50s"
    };
    DWORD elapsed_ms = GetTickCount() - started_at;
    static DWORD next_process_snapshot_ms = 2000U;

    while (elapsed_ms >= next_process_snapshot_ms) {
        char process_stage[32];
        (void)snprintf(process_stage, sizeof(process_stage), "poll_%lus",
                       (unsigned long)(next_process_snapshot_ms / 1000U));
        report_matching_processes(expected_process_path, process_stage,
                                  next_process_snapshot_ms);
        next_process_snapshot_ms += 2000U;
    }

    while (*next_checkpoint < (unsigned int)(sizeof(checkpoints_ms) / sizeof(checkpoint_names[0])) &&
           elapsed_ms >= checkpoints_ms[*next_checkpoint]) {
        fprintf(stderr, "VSCODE_AB_CHECKPOINT stage=%s elapsed_ms=%lu\n",
                checkpoint_names[*next_checkpoint], (unsigned long)elapsed_ms);
        report_window_snapshot(checkpoint_names[*next_checkpoint], NULL);
        (*next_checkpoint)++;
    }
}

static BOOL probe_vscode_window(HWND hwnd, const char *stage) {
    DWORD_PTR message_result = 0;
    SetLastError(ERROR_SUCCESS);
    if (!SendMessageTimeoutA(hwnd, WM_NULL, 0, 0,
                             SMTO_ABORTIFHUNG | SMTO_BLOCK, 5000, &message_result)) {
        fprintf(stderr, "VSCODE_AB_RESPONSIVENESS stage=%s result=failed error=%lu\n",
                stage, (unsigned long)GetLastError());
        return FALSE;
    }
    fprintf(stderr, "VSCODE_AB_RESPONSIVENESS stage=%s result=responsive\n", stage);
    return TRUE;
}

int main(int argc, char **argv) {
    STARTUPINFOA startup;
    PROCESS_INFORMATION process;
    window_search search;
    char command_line[32768];
    char application_directory[MAX_PATH];
    char expected_process_path[MAX_PATH];
    const char *document_name;
    const char *application_arguments;
    const char *application_basename;
    const char *expected_image = NULL;
    const char *expected_window_text = NULL;
    BOOL match_any_title = FALSE;
    char *last_separator;
    static const char application_root[] = "C:\\NexaOSCompat\\real-apps\\";
    static const char document_root[] = "C:\\NexaOSCompat\\";
    static const char libreoffice_app_path[] = "C:\\Program Files\\LibreOffice\\program\\soffice.exe";
    int command_length;
    DWORD wait_result, exit_code = 1;
    unsigned int attempt;
    BOOL openttd_mode = FALSE;
    HANDLE owner_process = NULL;
    BOOL close_owner_handle = FALSE;
    BOOL text_import_accepted = FALSE;
    BOOL vscode_ab_diagnostics = FALSE;
    DWORD vscode_ab_started_at = 0;
    unsigned int vscode_ab_next_checkpoint = 0;

    if (argc != 4 || argv[1][0] == '\0' || argv[2][0] == '\0') {
        fprintf(stderr, "Usage: real-app-window-smoke.exe <fixed application> <document-or-window-token> <fixed application-arguments>\n");
        return 2;
    }
    document_name = strrchr(argv[2], '\\');
    document_name = document_name ? document_name + 1 : argv[2];
    if (document_name[0] == '\0') return 2;
    application_arguments = argv[3];
    application_basename = strrchr(argv[1], '\\');
    application_basename = application_basename ? application_basename + 1 : argv[1];

    if ((strncmp(argv[1], application_root, sizeof(application_root) - 1) != 0 &&
         strcmp(argv[1], libreoffice_app_path) != 0) ||
        strncmp(argv[2], document_root, sizeof(document_root) - 1) != 0 ||
        strstr(argv[1], "..") != NULL || strstr(argv[2], "..") != NULL ||
        strchr(argv[1], '"') != NULL || strchr(argv[2], '"') != NULL) {
        fprintf(stderr, "Only fixed NexaOS compatibility application and document paths are accepted\n");
        return 2;
    }

    if (strcmp(application_basename, "Notepad++.exe") == 0) {
        if (strcmp(application_arguments, "-multiInst -nosession") != 0) return 2;
    } else if (strcmp(application_basename, "SumatraPDF.exe") == 0) {
        if (application_arguments[0] != '\0') return 2;
    } else if (strcmp(application_basename, "Code.exe") == 0) {
        static const char expected[] =
            "--disable-gpu --no-sandbox --disable-extensions --enable-logging=file "
            "--log-file=C:\\NexaOSCompat\\electron-debug.log --v=1 "
            "--user-data-dir=C:\\NexaOSCompat\\vscode-profile "
            "--extensions-dir=C:\\NexaOSCompat\\vscode-extensions --new-window";
        static const char expected_direct_composition[] =
            "--disable-gpu --disable-direct-composition --no-sandbox --disable-extensions --enable-logging=file "
            "--log-file=C:\\NexaOSCompat\\electron-debug.log --v=1 "
            "--user-data-dir=C:\\NexaOSCompat\\vscode-profile "
            "--extensions-dir=C:\\NexaOSCompat\\vscode-extensions --new-window";
        if (strcmp(application_arguments, expected) != 0 &&
            strcmp(application_arguments, expected_direct_composition) != 0) return 2;
        fprintf(stderr, "VSCODE_AB_PROFILE=%s\n",
                strstr(application_arguments, "--disable-direct-composition") != NULL
                    ? "disable-direct-composition" : "baseline");
        expected_image = argv[1];
        if (strstr(argv[1], "\\electron-minimal\\") != NULL) {
            // The minimal Electron control must show its own marker window,
            // not the VS Code workbench or the Wine console.
            expected_window_text = "NEXAOS_MINIMAL_ELECTRON_WINDOW";
        } else {
            // VS Code's title varies with workspace state, but its visible
            // window must still belong to this exact Code.exe image.
            match_any_title = TRUE;
        }
    } else if (strcmp(application_basename, "soffice.exe") == 0) {
        static const char expected[] =
            "--calc --nologo --nodefault --norestore --nolockcheck "
            "--nofirststartwizard -env:UserInstallation=file:///C:/NexaOSCompat/lo-profile-calc-gui";
        if (strcmp(argv[1], libreoffice_app_path) != 0 ||
            strcmp(application_arguments, expected) != 0) return 2;
        strcpy(expected_process_path, "C:\\Program Files\\LibreOffice\\program\\soffice.bin");
        expected_image = expected_process_path;
    } else if (strcmp(application_basename, "openttd.exe") == 0) {
        static const char expected[] = "-I OpenGFX -g -v win32 -s null -m null -x";
        if (strcmp(application_arguments, expected) != 0) return 2;
        openttd_mode = TRUE;
    } else {
        fprintf(stderr, "Only fixed Notepad++, SumatraPDF, Visual Studio Code, LibreOffice Calc and OpenTTD workflows are accepted\n");
        return 2;
    }

    if (strlen(argv[1]) >= sizeof(application_directory)) return 2;
    strcpy(application_directory, argv[1]);
    last_separator = strrchr(application_directory, '\\');
    if (last_separator == NULL) return 2;
    *last_separator = '\0';

    if (openttd_mode) {
        command_length = snprintf(command_line, sizeof(command_line), "\"%s\" %s", argv[1], application_arguments);
        search.window_text = "OpenTTD";
    } else {
        command_length = snprintf(command_line, sizeof(command_line),
            "\"%s\" %s \"%s\"", argv[1], application_arguments, argv[2]);
        search.window_text = document_name;
    }
    if (expected_window_text != NULL) search.window_text = expected_window_text;
    if (command_length < 0 || (size_t)command_length >= sizeof(command_line)) {
        fprintf(stderr, "Could not construct application command line\n");
        return 2;
    }

    ZeroMemory(&startup, sizeof(startup));
    ZeroMemory(&process, sizeof(process));
    startup.cb = sizeof(startup);
    if (!CreateProcessA(argv[1], command_line, NULL, NULL, FALSE, 0,
                        NULL, application_directory, &startup, &process)) {
        fprintf(stderr, "CreateProcessA failed: %lu\n", GetLastError());
        return 1;
    }

    {
        char diagnostics_value[8];
        vscode_ab_diagnostics =
            GetEnvironmentVariableA("NEXAOS_VSCODE_AB_DIAGNOSTICS",
                                    diagnostics_value, (DWORD)sizeof(diagnostics_value)) > 0 &&
            strcmp(diagnostics_value, "1") == 0 &&
            strcmp(application_basename, "Code.exe") == 0;
        if (vscode_ab_diagnostics) {
            vscode_ab_started_at = GetTickCount();
            fprintf(stderr, "VSCODE_AB_PROCESS_STARTED pid=%lu command_line=\"%s\"\n",
                    (unsigned long)process.dwProcessId, command_line);
        }
    }

    search.process_id = process.dwProcessId;
    search.owner_process_id = process.dwProcessId;
    search.expected_process_path = expected_image;
    search.match_any_title = match_any_title;
    search.reject_text_import_dialog = (strcmp(application_basename, "soffice.exe") == 0);
    search.matched_title[0] = '\0';
    search.result = NULL;
    if (!vscode_ab_diagnostics) {
        (void)WaitForInputIdle(process.hProcess, 15000);
    }
    for (attempt = 0; attempt < (expected_image == NULL ? 100U : 200U); ++attempt) {
        if (vscode_ab_diagnostics) {
            report_vscode_ab_checkpoints(expected_image, vscode_ab_started_at,
                                         &vscode_ab_next_checkpoint);
        }
        search.result = NULL;
        EnumWindows(find_target_window, (LPARAM)&search);
        if (search.result != NULL) break;
        if (expected_image == NULL && WaitForSingleObject(process.hProcess, 0) == WAIT_OBJECT_0) break;
        if (search.reject_text_import_dialog && !text_import_accepted) {
            window_search import_search = search;
            INPUT enter[2];
            import_search.result = NULL;
            EnumWindows(find_text_import_dialog, (LPARAM)&import_search);
            if (import_search.result != NULL) {
                BOOL brought_to_top;
                BOOL set_foreground;
                UINT input_count;
                DWORD dialog_pid = import_search.owner_process_id;
                brought_to_top = BringWindowToTop(import_search.result);
                set_foreground = SetForegroundWindow(import_search.result);
                fprintf(stderr,
                        "DIALOG_DIAGNOSTIC stage=before_enter hwnd=%p pid=%lu visible=%u title=\"%s\" brought_to_top=%u set_foreground=%u foreground=%p\n",
                        (void *)import_search.result, (unsigned long)dialog_pid,
                        (unsigned int)(IsWindowVisible(import_search.result) ? 1U : 0U),
                        import_search.matched_title,
                        (unsigned int)(brought_to_top ? 1U : 0U),
                        (unsigned int)(set_foreground ? 1U : 0U),
                        (void *)GetForegroundWindow());
                report_window_snapshot("calc_before_enter", import_search.result);
                ZeroMemory(enter, sizeof(enter));
                enter[0].type = INPUT_KEYBOARD;
                enter[0].ki.wVk = VK_RETURN;
                enter[1] = enter[0];
                enter[1].ki.dwFlags = KEYEVENTF_KEYUP;
                input_count = SendInput(2U, enter, sizeof(INPUT));
                fprintf(stderr,
                        "INPUT_DIAGNOSTIC target=libreoffice_text_import hwnd=%p sent=%u expected=2\n",
                        (void *)import_search.result, input_count);
                if (input_count != 2U) {
                    fprintf(stderr, "Could not accept LibreOffice CSV text-import dialog: %lu\n",
                            (unsigned long)GetLastError());
                    report_window_snapshot("calc_sendinput_failed", import_search.result);
                    break;
                }
                text_import_accepted = TRUE;
                fprintf(stderr, "Accepted LibreOffice CSV text-import dialog; waiting for the Calc worksheet window.\n");
                Sleep(500);
                fprintf(stderr,
                        "DIALOG_DIAGNOSTIC stage=after_enter hwnd=%p still_exists=%u visible=%u foreground=%p\n",
                        (void *)import_search.result,
                        (unsigned int)(IsWindow(import_search.result) ? 1U : 0U),
                        (unsigned int)(IsWindowVisible(import_search.result) ? 1U : 0U),
                        (void *)GetForegroundWindow());
                report_window_snapshot("calc_after_enter", import_search.result);
            }
        }
        Sleep(250);
    }
    if (vscode_ab_diagnostics) {
        report_vscode_ab_checkpoints(expected_image, vscode_ab_started_at,
                                     &vscode_ab_next_checkpoint);
    }
    if (search.result == NULL) {
        if (search.match_any_title) {
            fprintf(stderr, "No visible window owned by the exact target application process was found\n");
        } else {
            fprintf(stderr, "No visible target application window was found (expected title text: %s)\n",
                    search.window_text);
        }
        report_window_failure(process.hProcess, process.dwProcessId,
                              expected_image, search.window_text);
        if (WaitForSingleObject(process.hProcess, 0) != WAIT_OBJECT_0) {
            TerminateProcess(process.hProcess, 1);
        }
        WaitForSingleObject(process.hProcess, 5000);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        return 1;
    }

    fprintf(stderr, "Verified visible application window title: %s\n", search.matched_title);

    if (vscode_ab_diagnostics) {
        char soak_value[16];
        char *end_pointer = NULL;
        unsigned long soak_seconds = 55UL;
        DWORD configured_length = GetEnvironmentVariableA(
            "NEXAOS_VSCODE_AB_SOAK_SECONDS", soak_value, (DWORD)sizeof(soak_value));
        DWORD_PTR message_result = 0;
        DWORD elapsed_ms;

        if (configured_length > 0 && configured_length < sizeof(soak_value)) {
            unsigned long configured_seconds = strtoul(soak_value, &end_pointer, 10);
            if (end_pointer != soak_value && *end_pointer == '\0' &&
                configured_seconds >= 50UL && configured_seconds <= 60UL) {
                soak_seconds = configured_seconds;
            }
        }
        if (!probe_vscode_window(search.result, "before_soak")) {
            report_window_failure(process.hProcess, process.dwProcessId,
                                  expected_image, search.window_text);
            TerminateProcess(process.hProcess, 1);
            WaitForSingleObject(process.hProcess, 5000);
            CloseHandle(process.hThread);
            CloseHandle(process.hProcess);
            return 1;
        }
        fprintf(stderr, "VSCODE_AB_SOAK_BEGIN duration_seconds=%lu window=\"%s\"\n",
                soak_seconds, search.matched_title);
        while ((elapsed_ms = GetTickCount() - vscode_ab_started_at) <
               (DWORD)(soak_seconds * 1000UL)) {
            report_vscode_ab_checkpoints(expected_image, vscode_ab_started_at,
                                         &vscode_ab_next_checkpoint);
            Sleep(100);
        }
        report_vscode_ab_checkpoints(expected_image, vscode_ab_started_at,
                                     &vscode_ab_next_checkpoint);
        if (!SendMessageTimeoutA(search.result, WM_NULL, 0, 0,
                                 SMTO_ABORTIFHUNG | SMTO_BLOCK, 5000, &message_result)) {
            fprintf(stderr, "VSCODE_AB_RESPONSIVENESS stage=after_soak result=failed error=%lu\n",
                    (unsigned long)GetLastError());
            report_window_failure(process.hProcess, process.dwProcessId,
                                  expected_image, search.window_text);
            TerminateProcess(process.hProcess, 1);
            WaitForSingleObject(process.hProcess, 5000);
            CloseHandle(process.hThread);
            CloseHandle(process.hProcess);
            return 1;
        }
        fprintf(stderr, "VSCODE_AB_RESPONSIVENESS stage=after_soak result=responsive elapsed_ms=%lu\n",
                (unsigned long)elapsed_ms);
    }

    owner_process = process.hProcess;
    if (search.owner_process_id != process.dwProcessId) {
        owner_process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
                                    FALSE, search.owner_process_id);
        if (owner_process == NULL) {
            fprintf(stderr, "Could not open the verified application window process: %lu\n", GetLastError());
            CloseHandle(process.hThread);
            CloseHandle(process.hProcess);
            return 1;
        }
        close_owner_handle = TRUE;
    }

    {
        DWORD_PTR message_result = 0;
        if (!SendMessageTimeoutA(search.result, WM_CLOSE, 0, 0,
                                 SMTO_ABORTIFHUNG | SMTO_BLOCK, 5000, &message_result)) {
            fprintf(stderr, "Application window did not accept WM_CLOSE: %lu\n", GetLastError());
            TerminateProcess(owner_process, 1);
            WaitForSingleObject(owner_process, 5000);
            if (close_owner_handle) CloseHandle(owner_process);
            CloseHandle(process.hThread);
            CloseHandle(process.hProcess);
            return 1;
        }
    }

    wait_result = WaitForSingleObject(owner_process, 15000);
    if (wait_result != WAIT_OBJECT_0 ||
        !GetExitCodeProcess(owner_process, &exit_code) || exit_code != 0) {
        fprintf(stderr, "Application window process did not close cleanly (wait=%lu, exit=%lu)\n",
                wait_result, exit_code);
        TerminateProcess(owner_process, 1);
        WaitForSingleObject(owner_process, 5000);
        if (close_owner_handle) CloseHandle(owner_process);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        return 1;
    }

    if (close_owner_handle) {
        CloseHandle(owner_process);
        wait_result = WaitForSingleObject(process.hProcess, 15000);
        if (wait_result != WAIT_OBJECT_0 ||
            !GetExitCodeProcess(process.hProcess, &exit_code) || exit_code != 0) {
            fprintf(stderr, "Application launcher did not close cleanly (wait=%lu, exit=%lu)\n",
                    wait_result, exit_code);
            TerminateProcess(process.hProcess, 1);
            WaitForSingleObject(process.hProcess, 5000);
            CloseHandle(process.hThread);
            CloseHandle(process.hProcess);
            return 1;
        }
    }

    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    if (vscode_ab_diagnostics) {
        report_matching_processes(expected_image, "shutdown", GetTickCount() - vscode_ab_started_at);
        close_tracked_process_handles();
        fprintf(stderr, "VSCODE_AB_SHUTDOWN_OK: visible editor closed cleanly\n");
    }
    printf("NEXAOS_REAL_APP_WINDOW_OK: verified application window was detected and closed cleanly\n");
    return 0;
}

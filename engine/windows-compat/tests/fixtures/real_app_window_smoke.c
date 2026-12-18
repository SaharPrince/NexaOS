#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0600
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct window_search {
    DWORD process_id;
    DWORD owner_process_id;
    const char *window_text;
    const char *expected_process_path;
    BOOL match_any_title;
    BOOL reject_text_import_dialog;
    const char *empty_title_window_class;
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
    char class_name[128];
    int title_length;

    title[0] = '\0';
    class_name[0] = '\0';
    GetWindowThreadProcessId(hwnd, &process_id);
    if (process_id == 0 || !IsWindowVisible(hwnd)) return TRUE;
    title_length = GetWindowTextA(hwnd, title, (int)sizeof(title));
    if (title_length <= 0) {
        /* LibreOffice's visible Calc frame can have no caption after the
         * CSV import dialog closes. Permit only its SALFRAME class; process
         * identity is still checked against the exact soffice.bin path below. */
        if (search->empty_title_window_class == NULL ||
            GetClassNameA(hwnd, class_name, (int)sizeof(class_name)) <= 0 ||
            lstrcmpiA(class_name, search->empty_title_window_class) != 0) return TRUE;
    } else {
        if (search->reject_text_import_dialog && strncmp(title, "Text Import - [", 15) == 0) return TRUE;
        if (!search->match_any_title && strstr(title, search->window_text) == NULL) return TRUE;
    }
    if (search->expected_process_path != NULL) {
        if (!process_image_matches(process_id, search->expected_process_path)) return TRUE;
    } else if (process_id != search->process_id) {
        return TRUE;
    }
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

/*
 * Full command lines and Chromium --type roles are collected by the Linux
 * CI host's ps sampler. This Windows helper only retains process identity
 * and lifecycle; do not probe unsupported NT information class 60 here.
 */
typedef struct tracked_process_diagnostic {
    DWORD process_id;
    DWORD parent_process_id;
    HANDLE process_handle;
    BOOL present_in_snapshot;
    char image_path[MAX_PATH];
} tracked_process_diagnostic;

#define MAX_TRACKED_DIAGNOSTIC_PROCESSES 32U

static tracked_process_diagnostic tracked_processes[MAX_TRACKED_DIAGNOSTIC_PROCESSES];
static unsigned int tracked_process_count = 0;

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

            if (lstrcmpiA(entry.szExeFile, expected_basename) != 0) continue;
            read_process_image(entry.th32ProcessID, image_path, (DWORD)sizeof(image_path));
            if (image_path[0] != '\0' && lstrcmpiA(image_path, expected_process_path) != 0) continue;

            current_count++;
            tracked = find_tracked_process(entry.th32ProcessID);
            if (tracked == NULL) {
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
                tracked->process_handle = OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                    FALSE, entry.th32ProcessID
                );
                fprintf(stderr,
                        "PROCESS_TRACKING_DIAGNOSTIC stage=%s pid=%lu parent_pid=%lu image_path=\"%s\" command_line_source=host_process_tree\n",
                        stage ? stage : "unspecified",
                        (unsigned long)entry.th32ProcessID,
                        (unsigned long)entry.th32ParentProcessID,
                        tracked->image_path);
                if (tracked->process_handle == NULL) {
                    fprintf(stderr,
                            "PROCESS_TRACKING_OPEN_DIAGNOSTIC stage=%s pid=%lu winerr=%lu\n",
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
            "PROCESS_SNAPSHOT_DIAGNOSTIC stage=%s elapsed_ms=%lu matching_processes=%u tracked_processes=%u command_line_source=host_process_tree\n",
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
                "PROCESS_LIFECYCLE_DIAGNOSTIC stage=%s elapsed_ms=%lu pid=%lu parent_pid=%lu present_in_snapshot=%u state=%s wait_state=%lu exit_code=%s%lu image_path=\"%s\" command_line_source=host_process_tree\n",
                stage ? stage : "unspecified", (unsigned long)elapsed_ms,
                (unsigned long)tracked->process_id,
                (unsigned long)tracked->parent_process_id,
                (unsigned int)(tracked->present_in_snapshot ? 1U : 0U),
                state, (unsigned long)wait_state,
                exit_code_available ? "" : "unavailable/",
                (unsigned long)exit_code,
                tracked->image_path);
    }
}
static void report_target_thread_windows(const char *stage) {
    HANDLE snapshot;
    THREADENTRY32 entry;
    window_diagnostic diagnostic;
    unsigned int matching_threads = 0;

    diagnostic.stage = stage ? stage : "unspecified";
    diagnostic.count = 0;
    snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "THREAD_WINDOW_DIAGNOSTIC stage=%s snapshot_failed=%lu\n",
                diagnostic.stage, (unsigned long)GetLastError());
        return;
    }

    ZeroMemory(&entry, sizeof(entry));
    entry.dwSize = sizeof(entry);
    if (Thread32First(snapshot, &entry)) {
        do {
            tracked_process_diagnostic *tracked =
                find_tracked_process(entry.th32OwnerProcessID);
            if (tracked == NULL || !tracked->present_in_snapshot) continue;
            matching_threads++;
            fprintf(stderr,
                    "THREAD_ENUM_DIAGNOSTIC stage=%s thread_id=%lu pid=%lu\n",
                    diagnostic.stage, (unsigned long)entry.th32ThreadID,
                    (unsigned long)entry.th32OwnerProcessID);
            (void)EnumThreadWindows(entry.th32ThreadID, report_all_windows,
                                    (LPARAM)&diagnostic);
            if (diagnostic.count >= 96U) break;
        } while (Thread32Next(snapshot, &entry));
    }
    CloseHandle(snapshot);
    fprintf(stderr,
            "THREAD_WINDOW_DIAGNOSTIC stage=%s matching_threads=%u enumerated_windows=%u\n",
            diagnostic.stage, matching_threads, diagnostic.count);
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
    if (expected_process_path != NULL) {
        report_target_thread_windows("target_thread_failure");
    }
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

    while (*next_checkpoint < (unsigned int)(sizeof(checkpoints_ms) / sizeof(checkpoints_ms[0])) &&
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

/*
 * LibreOffice closes the CSV import dialog before its Calc frame is ready to
 * process shutdown messages. Require the verified worksheet window's message
 * pump to become responsive before sending WM_CLOSE; otherwise the test can
 * mistake a transient import/layout phase for a completed GUI workflow.
 */
static BOOL wait_for_window_responsive(HWND hwnd, const char *stage, DWORD timeout_ms) {
    DWORD started_at = GetTickCount();
    DWORD attempts = 0;
    DWORD last_error = ERROR_SUCCESS;

    while ((GetTickCount() - started_at) < timeout_ms) {
        DWORD_PTR message_result = 0;
        SetLastError(ERROR_SUCCESS);
        if (SendMessageTimeoutA(hwnd, WM_NULL, 0, 0,
                               SMTO_ABORTIFHUNG | SMTO_BLOCK, 1000, &message_result)) {
            fprintf(stderr,
                    "WINDOW_RESPONSIVENESS stage=%s result=responsive elapsed_ms=%lu attempts=%lu\n",
                    stage, (unsigned long)(GetTickCount() - started_at),
                    (unsigned long)attempts);
            return TRUE;
        }
        last_error = GetLastError();
        attempts++;
        Sleep(250);
    }

    fprintf(stderr,
            "WINDOW_RESPONSIVENESS stage=%s result=timeout elapsed_ms=%lu attempts=%lu last_error=%lu\n",
            stage, (unsigned long)(GetTickCount() - started_at),
            (unsigned long)attempts, (unsigned long)last_error);
    return FALSE;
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
    const char *empty_title_window_class = NULL;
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
    BOOL libreoffice_blank_mode = FALSE;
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
        static const char expected_csv[] =
            "--calc --nologo --nodefault --norestore --nolockcheck "
            "--nofirststartwizard -env:UserInstallation=file:///C:/NexaOSCompat/lo-profile-calc-gui";
        static const char expected_blank[] =
            "--calc --nologo --nodefault --norestore --nolockcheck "
            "--nofirststartwizard -env:UserInstallation=file:///C:/NexaOSCompat/lo-profile-calc-blank";
        if (strcmp(argv[1], libreoffice_app_path) != 0 ||
            (strcmp(application_arguments, expected_csv) != 0 &&
             strcmp(application_arguments, expected_blank) != 0)) return 2;
        libreoffice_blank_mode = (strcmp(application_arguments, expected_blank) == 0);
        strcpy(expected_process_path, "C:\\Program Files\\LibreOffice\\program\\soffice.bin");
        expected_image = expected_process_path;
        empty_title_window_class = "SALFRAME";
        if (libreoffice_blank_mode) match_any_title = TRUE;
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
    } else if (libreoffice_blank_mode) {
        command_length = snprintf(command_line, sizeof(command_line), "\"%s\" %s",
                                  argv[1], application_arguments);
        search.window_text = "any Calc window";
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
    search.empty_title_window_class = empty_title_window_class;
    search.reject_text_import_dialog = (strcmp(application_basename, "soffice.exe") == 0 &&
                                          !libreoffice_blank_mode);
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

    if (search.matched_title[0] != '\0') {
        fprintf(stderr, "Verified visible application window title: %s\n", search.matched_title);
    } else {
        fprintf(stderr, "Verified visible application window with approved empty-title class: %s\n",
                search.empty_title_window_class ? search.empty_title_window_class : "(unexpected)");
    }

    /* Record HWND/PID/image/style while the target window is still alive. */
    report_window_snapshot("matched_before_close", search.result);
    {
        char hold_text[16];
        DWORD hold_length = GetEnvironmentVariableA(
            "NEXAOS_WINDOW_DIAGNOSTIC_HOLD_MS", hold_text, (DWORD)sizeof(hold_text));
        if (hold_length > 0 && hold_length < sizeof(hold_text)) {
            char *end_pointer = NULL;
            unsigned long hold_ms = strtoul(hold_text, &end_pointer, 10);
            if (end_pointer != hold_text && *end_pointer == '\0' &&
                hold_ms >= 100UL && hold_ms <= 5000UL) {
                fprintf(stderr,
                        "WINDOW_DIAGNOSTIC_HOLD_BEGIN duration_ms=%lu hwnd=%p visible=%u\n",
                        hold_ms, (void *)search.result,
                        (unsigned int)(IsWindowVisible(search.result) ? 1U : 0U));
                Sleep((DWORD)hold_ms);
                fprintf(stderr,
                        "WINDOW_DIAGNOSTIC_HOLD_END hwnd=%p is_window=%u visible=%u\n",
                        (void *)search.result,
                        (unsigned int)(IsWindow(search.result) ? 1U : 0U),
                        (unsigned int)(IsWindowVisible(search.result) ? 1U : 0U));
                report_window_snapshot("matched_after_diagnostic_hold", search.result);
            }
        }
    }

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

    if (strcmp(application_basename, "soffice.exe") == 0 &&
        !wait_for_window_responsive(search.result,
                                    libreoffice_blank_mode ? "calc_blank_startup" : "calc_after_csv_import",
                                    15000U)) {
        fprintf(stderr, "LibreOffice Calc window did not become responsive during %s.\\n",
                libreoffice_blank_mode ? "blank-sheet startup" : "CSV import");
        report_window_snapshot("calc_unresponsive_after_import", search.result);
        report_matching_processes(expected_image, "calc_unresponsive_after_import", 15000U);
        report_target_thread_windows("calc_unresponsive_after_import");
        TerminateProcess(owner_process, 1);
        WaitForSingleObject(owner_process, 5000);
        if (close_owner_handle) CloseHandle(owner_process);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        return 1;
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
        fprintf(stderr,
                "WINDOW_CLOSE_DIAGNOSTIC hwnd=%p is_window=%u visible=%u foreground=%p method=WM_CLOSE\n",
                (void *)search.result,
                (unsigned int)(IsWindow(search.result) ? 1U : 0U),
                (unsigned int)(IsWindowVisible(search.result) ? 1U : 0U),
                (void *)GetForegroundWindow());
        report_window_snapshot("close_timeout", search.result);
        if (expected_process_path != NULL) {
            report_matching_processes(expected_process_path, "close_timeout", 15000U);
            report_target_thread_windows("close_timeout");
        }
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

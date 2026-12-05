#include <windows.h>
#include <stdio.h>
#include <string.h>

#define API_SUCCESS_MARKER "NEXAOS_WIN32_API_OK"
#define REGISTRY_PATH "Software\\NexaOS\\CompatibilitySmoke"
#define REGISTRY_VALUE "SmokeValue"
#define REGISTRY_EXPECTED 0x4e455841UL

static int fail_win32(const char *operation) {
    fprintf(stderr, "%s failed (Win32 error %lu)\n",
            operation, (unsigned long)GetLastError());
    return 0;
}

static int test_file_io(void) {
    char directory[MAX_PATH];
    char path[MAX_PATH];
    char readback[64] = {0};
    static const char payload[] = "NexaOS disposable filesystem compatibility fixture";
    DWORD directory_length = GetTempPathA((DWORD)sizeof(directory), directory);
    if (directory_length == 0 || directory_length >= sizeof(directory)) {
        return fail_win32("GetTempPathA");
    }
    if (GetTempFileNameA(directory, "nxa", 0, path) == 0) {
        return fail_win32("GetTempFileNameA");
    }

    HANDLE file = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        DeleteFileA(path);
        return fail_win32("CreateFileA");
    }

    DWORD written = 0;
    DWORD read_count = 0;
    BOOL ok = WriteFile(file, payload, (DWORD)sizeof(payload), &written, NULL)
        && written == (DWORD)sizeof(payload)
        && SetFilePointer(file, 0, NULL, FILE_BEGIN) != INVALID_SET_FILE_POINTER
        && ReadFile(file, readback, (DWORD)sizeof(readback), &read_count, NULL)
        && read_count == (DWORD)sizeof(payload)
        && memcmp(payload, readback, sizeof(payload)) == 0;
    DWORD error = ok ? ERROR_SUCCESS : GetLastError();
    CloseHandle(file);
    if (!DeleteFileA(path) && ok) {
        return fail_win32("DeleteFileA");
    }
    if (!ok) {
        fprintf(stderr, "temporary file read/write verification failed (error %lu)\n",
                (unsigned long)error);
        return 0;
    }
    return 1;
}

static int test_registry(void) {
    HKEY key = NULL;
    DWORD disposition = 0;
    LSTATUS status = RegCreateKeyExA(
        HKEY_CURRENT_USER, REGISTRY_PATH, 0, NULL, REG_OPTION_NON_VOLATILE,
        KEY_QUERY_VALUE | KEY_SET_VALUE, NULL, &key, &disposition);
    if (status != ERROR_SUCCESS) {
        fprintf(stderr, "RegCreateKeyExA failed (%ld)\n", (long)status);
        return 0;
    }

    DWORD expected = REGISTRY_EXPECTED;
    status = RegSetValueExA(key, REGISTRY_VALUE, 0, REG_DWORD,
                            (const BYTE *)&expected, sizeof(expected));
    DWORD actual = 0;
    DWORD actual_size = sizeof(actual);
    DWORD value_type = 0;
    if (status == ERROR_SUCCESS) {
        status = RegQueryValueExA(key, REGISTRY_VALUE, NULL, &value_type,
                                  (BYTE *)&actual, &actual_size);
    }
    if (status == ERROR_SUCCESS
        && (value_type != REG_DWORD || actual_size != sizeof(actual)
            || actual != expected)) {
        status = ERROR_INVALID_DATA;
    }
    if (status == ERROR_SUCCESS) {
        status = RegDeleteValueA(key, REGISTRY_VALUE);
    }
    RegCloseKey(key);
    if (status == ERROR_SUCCESS) {
        status = RegDeleteKeyA(HKEY_CURRENT_USER, REGISTRY_PATH);
    }
    if (status != ERROR_SUCCESS) {
        fprintf(stderr, "registry create/query/delete verification failed (%ld)\n",
                (long)status);
        return 0;
    }
    return 1;
}

static DWORD WINAPI signal_event_thread(LPVOID parameter) {
    HANDLE event = (HANDLE)parameter;
    return SetEvent(event) ? 0 : 1;
}

static int test_thread_synchronization(void) {
    HANDLE event = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (event == NULL) {
        return fail_win32("CreateEventA");
    }
    DWORD thread_id = 0;
    HANDLE thread = CreateThread(NULL, 0, signal_event_thread, event, 0, &thread_id);
    if (thread == NULL) {
        CloseHandle(event);
        return fail_win32("CreateThread");
    }

    DWORD thread_wait = WaitForSingleObject(thread, 5000);
    DWORD exit_code = 1;
    BOOL got_exit_code = GetExitCodeThread(thread, &exit_code);
    DWORD event_wait = WaitForSingleObject(event, 0);
    CloseHandle(thread);
    CloseHandle(event);
    if (thread_wait != WAIT_OBJECT_0 || !got_exit_code || exit_code != 0
        || event_wait != WAIT_OBJECT_0) {
        fprintf(stderr, "thread/event synchronization verification failed\n");
        return 0;
    }
    return 1;
}

static int test_process_creation(void) {
    char image[MAX_PATH];
    char command_line[MAX_PATH + 32];
    DWORD length = GetModuleFileNameA(NULL, image, (DWORD)sizeof(image));
    if (length == 0 || length >= sizeof(image)) {
        return fail_win32("GetModuleFileNameA");
    }

    int command_length = snprintf(command_line, sizeof(command_line),
                                  "\"%s\" --child", image);
    if (command_length < 0 || (size_t)command_length >= sizeof(command_line)) {
        fprintf(stderr, "child process command line exceeded its bound\n");
        return 0;
    }

    STARTUPINFOA startup;
    PROCESS_INFORMATION process;
    ZeroMemory(&startup, sizeof(startup));
    ZeroMemory(&process, sizeof(process));
    startup.cb = sizeof(startup);
    if (!CreateProcessA(image, command_line, NULL, NULL, FALSE, CREATE_NO_WINDOW,
                        NULL, NULL, &startup, &process)) {
        return fail_win32("CreateProcessA");
    }

    DWORD wait_result = WaitForSingleObject(process.hProcess, 10000);
    DWORD child_exit = 0;
    BOOL got_exit = wait_result == WAIT_OBJECT_0
        && GetExitCodeProcess(process.hProcess, &child_exit);
    if (wait_result != WAIT_OBJECT_0) {
        TerminateProcess(process.hProcess, 1);
        WaitForSingleObject(process.hProcess, 2000);
    }
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);

    if (!got_exit || child_exit != 23) {
        fprintf(stderr, "CreateProcessA child exit verification failed\n");
        return 0;
    }
    return 1;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--child") == 0) {
        return 23;
    }
    if (!test_file_io() || !test_registry()
        || !test_thread_synchronization() || !test_process_creation()) {
        return 1;
    }
    puts(API_SUCCESS_MARKER);
    fflush(stdout);
    return 0;
}

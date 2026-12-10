#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <bcrypt.h>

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
    static const WCHAR registry_path[] =
        L"Software\\NexaOS\\CompatibilitySmokeTypes";
    static const WCHAR display_name[] = L"NexaOS Unicode registry fixture";
    static const WCHAR display_value_name[] = L"DisplayName";
    static const WCHAR counter_value_name[] = L"Counter64";
    static const WCHAR payload_value_name[] = L"BinaryPayload";
    static const ULONGLONG expected_counter = 0x4e4558414f530001ULL;
    static const BYTE expected_payload[] = {0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff};

    HKEY root = NULL;
    HKEY values = NULL;
    DWORD disposition = 0;
    DWORD value_count = 0;
    DWORD query_type = 0;
    ULONGLONG actual_counter = 0;
    DWORD actual_size = sizeof(actual_counter);
    LSTATUS status = RegCreateKeyExW(
        HKEY_CURRENT_USER, registry_path, 0, NULL, REG_OPTION_NON_VOLATILE,
        KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_ENUMERATE_SUB_KEYS,
        NULL, &root, &disposition
    );
    if (status != ERROR_SUCCESS) {
        fprintf(stderr, "RegCreateKeyExW(root) failed (%ld)\n", (long)status);
        return 0;
    }

    status = RegCreateKeyExW(
        root, L"Values", 0, NULL, REG_OPTION_NON_VOLATILE,
        KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_ENUMERATE_SUB_KEYS,
        NULL, &values, &disposition
    );
    if (status != ERROR_SUCCESS) {
        fprintf(stderr, "RegCreateKeyExW(Values) failed (%ld)\n", (long)status);
        goto cleanup;
    }

    status = RegSetValueExW(
        values, display_value_name, 0, REG_SZ,
        (const BYTE *)display_name, (DWORD)sizeof(display_name)
    );
    if (status == ERROR_SUCCESS) {
        status = RegSetValueExW(
            values, counter_value_name, 0, REG_QWORD,
            (const BYTE *)&expected_counter, (DWORD)sizeof(expected_counter)
        );
    }
    if (status == ERROR_SUCCESS) {
        status = RegSetValueExW(
            values, payload_value_name, 0, REG_BINARY,
            expected_payload, (DWORD)sizeof(expected_payload)
        );
    }
    if (status != ERROR_SUCCESS) {
        fprintf(stderr, "RegSetValueExW(multiple value types) failed (%ld)\n",
                (long)status);
        goto cleanup;
    }

    status = RegQueryInfoKeyW(
        values, NULL, NULL, NULL, NULL, NULL, NULL,
        &value_count, NULL, NULL, NULL, NULL
    );
    if (status != ERROR_SUCCESS || value_count != 3) {
        fprintf(stderr,
                "RegQueryInfoKeyW returned an unexpected value count (%ld, %lu)\n",
                (long)status, (unsigned long)value_count);
        goto cleanup;
    }

    status = RegQueryValueExW(
        values, counter_value_name, NULL, &query_type,
        (BYTE *)&actual_counter, &actual_size
    );
    if (status != ERROR_SUCCESS || query_type != REG_QWORD
        || actual_size != sizeof(actual_counter)
        || actual_counter != expected_counter) {
        fprintf(stderr, "RegQueryValueExW(REG_QWORD) returned unexpected data (%ld)\n",
                (long)status);
        goto cleanup;
    }

    BOOL saw_display = FALSE;
    BOOL saw_counter = FALSE;
    BOOL saw_payload = FALSE;
    for (DWORD index = 0; index < value_count; ++index) {
        WCHAR name[64] = {0};
        BYTE data[128] = {0};
        DWORD name_chars = (DWORD)(sizeof(name) / sizeof(name[0]));
        DWORD data_bytes = (DWORD)sizeof(data);
        DWORD type = 0;
        status = RegEnumValueW(
            values, index, name, &name_chars, NULL,
            &type, data, &data_bytes
        );
        if (status != ERROR_SUCCESS) {
            fprintf(stderr, "RegEnumValueW(%lu) failed (%ld)\n",
                    (unsigned long)index, (long)status);
            goto cleanup;
        }

        if (wcscmp(name, display_value_name) == 0) {
            saw_display = type == REG_SZ
                && data_bytes == sizeof(display_name)
                && memcmp(data, display_name, sizeof(display_name)) == 0;
        } else if (wcscmp(name, counter_value_name) == 0) {
            saw_counter = type == REG_QWORD
                && data_bytes == sizeof(expected_counter)
                && memcmp(data, &expected_counter, sizeof(expected_counter)) == 0;
        } else if (wcscmp(name, payload_value_name) == 0) {
            saw_payload = type == REG_BINARY
                && data_bytes == sizeof(expected_payload)
                && memcmp(data, expected_payload, sizeof(expected_payload)) == 0;
        } else {
            fprintf(stderr, "RegEnumValueW returned an unexpected value name\n");
            status = ERROR_INVALID_DATA;
            goto cleanup;
        }
    }

    if (!saw_display || !saw_counter || !saw_payload) {
        fprintf(stderr, "RegEnumValueW did not return all expected values\n");
        status = ERROR_INVALID_DATA;
        goto cleanup;
    }

    {
        WCHAR extra_name[64] = {0};
        DWORD extra_name_chars = (DWORD)(sizeof(extra_name) / sizeof(extra_name[0]));
        DWORD extra_data_bytes = 0;
        status = RegEnumValueW(
            values, value_count, extra_name, &extra_name_chars, NULL,
            NULL, NULL, &extra_data_bytes
        );
        if (status != ERROR_NO_MORE_ITEMS) {
            fprintf(stderr,
                    "RegEnumValueW end-of-list returned %ld instead of ERROR_NO_MORE_ITEMS\n",
                    (long)status);
            status = ERROR_INVALID_DATA;
            goto cleanup;
        }
    }

    status = ERROR_SUCCESS;

cleanup:
    if (values != NULL) {
        LSTATUS close_status = RegCloseKey(values);
        values = NULL;
        if (status == ERROR_SUCCESS && close_status != ERROR_SUCCESS) {
            status = close_status;
        }
    }
    if (root != NULL) {
        LSTATUS delete_child = RegDeleteKeyW(root, L"Values");
        if (status == ERROR_SUCCESS
            && delete_child != ERROR_SUCCESS
            && delete_child != ERROR_FILE_NOT_FOUND) {
            status = delete_child;
        }
        LSTATUS close_status = RegCloseKey(root);
        root = NULL;
        if (status == ERROR_SUCCESS && close_status != ERROR_SUCCESS) {
            status = close_status;
        }
    }
    LSTATUS delete_root = RegDeleteKeyW(HKEY_CURRENT_USER, registry_path);
    if (status == ERROR_SUCCESS
        && delete_root != ERROR_SUCCESS
        && delete_root != ERROR_FILE_NOT_FOUND) {
        status = delete_root;
    }
    if (status != ERROR_SUCCESS) {
        fprintf(stderr, "registry value enumeration/cleanup failed (%ld)\n",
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


static int test_unicode_file_and_memory_mapping(void) {
    WCHAR directory[MAX_PATH] = {0};
    WCHAR temporary_path[MAX_PATH] = {0};
    WCHAR unicode_path[MAX_PATH] = {0};
    DWORD directory_length = GetTempPathW(
        (DWORD)(sizeof(directory) / sizeof(directory[0])), directory
    );
    if (directory_length == 0 || directory_length >= MAX_PATH) {
        return fail_win32("GetTempPathW");
    }
    if (GetTempFileNameW(directory, L"nxa", 0, temporary_path) == 0) {
        return fail_win32("GetTempFileNameW(W)");
    }

    WCHAR *separator = wcsrchr(temporary_path, L'\\');
    if (separator == NULL) {
        DeleteFileW(temporary_path);
        fprintf(stderr, "Temporary path did not contain a directory separator\n");
        return 0;
    }
    size_t directory_chars = (size_t)(separator - temporary_path) + 1;
    static const WCHAR unicode_name[] = L"NexaOS-\x00e9-\x6d4b\x8bd5.tmp";
    size_t name_chars = (sizeof(unicode_name) / sizeof(unicode_name[0])) - 1;
    if (directory_chars + name_chars + 1 > (sizeof(unicode_path) / sizeof(unicode_path[0]))) {
        DeleteFileW(temporary_path);
        fprintf(stderr, "Unicode temporary file path exceeded MAX_PATH\n");
        return 0;
    }
    memcpy(unicode_path, temporary_path, directory_chars * sizeof(WCHAR));
    memcpy(unicode_path + directory_chars, unicode_name, (name_chars + 1) * sizeof(WCHAR));

    /* Rename a file that GetTempFileNameW has already created. This keeps the
       parent directory and initial file creation independent of Unicode path
       handling, isolating the wide-character rename/open behavior. */
    if (!MoveFileW(temporary_path, unicode_path)) {
        DWORD error = GetLastError();
        DeleteFileW(temporary_path);
        SetLastError(error);
        return fail_win32("MoveFileW(Unicode destination)");
    }

    static const char payload[] = "NexaOS memory-mapped file compatibility data";
    char readback[sizeof(payload)] = {0};
    HANDLE file = CreateFileW(
        unicode_path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
        FILE_ATTRIBUTE_TEMPORARY, NULL
    );
    if (file == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        DeleteFileW(unicode_path);
        SetLastError(error);
        return fail_win32("CreateFileW(open Unicode path)");
    }

    HANDLE mapping = NULL;
    void *view = NULL;
    int ok = 0;
    DWORD written = 0;
    if (!WriteFile(file, payload, (DWORD)sizeof(payload), &written, NULL)
        || written != (DWORD)sizeof(payload)) {
        fail_win32("WriteFile(mapped file)");
        goto cleanup;
    }
    if (!FlushFileBuffers(file)) {
        fail_win32("FlushFileBuffers(mapped file)");
        goto cleanup;
    }

    mapping = CreateFileMappingW(file, NULL, PAGE_READWRITE, 0, 0, NULL);
    if (mapping == NULL) {
        fail_win32("CreateFileMappingW");
        goto cleanup;
    }
    view = MapViewOfFile(mapping, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(payload));
    if (view == NULL) {
        fail_win32("MapViewOfFile");
        goto cleanup;
    }
    if (memcmp(view, payload, sizeof(payload)) != 0) {
        fprintf(stderr, "Mapped file contents did not match the written payload\n");
        goto cleanup;
    }

    ((char *)view)[0] = 'n';
    if (!FlushViewOfFile(view, sizeof(payload))) {
        fail_win32("FlushViewOfFile");
        goto cleanup;
    }
    if (!UnmapViewOfFile(view)) {
        fail_win32("UnmapViewOfFile");
        view = NULL;
        goto cleanup;
    }
    view = NULL;
    CloseHandle(mapping);
    mapping = NULL;

    if (SetFilePointer(file, 0, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER
        || !ReadFile(file, readback, (DWORD)sizeof(readback), &written, NULL)) {
        fail_win32("ReadFile(mapped file readback)");
        goto cleanup;
    }
    if (written != (DWORD)sizeof(readback)
        || readback[0] != 'n'
        || memcmp(readback + 1, payload + 1, sizeof(payload) - 1) != 0) {
        fprintf(stderr, "Memory-mapped update was not visible through file I/O\n");
        goto cleanup;
    }
    ok = 1;

cleanup:
    if (view != NULL) UnmapViewOfFile(view);
    if (mapping != NULL) CloseHandle(mapping);
    CloseHandle(file);
    if (!DeleteFileW(unicode_path) && ok) {
        return fail_win32("DeleteFileW(Unicode file)");
    }
    return ok;
}

static int test_unicode_environment(void) {
    static const WCHAR variable_name[] = L"NEXAOS_COMPAT_UNICODE_TEST_7C2A";
    static const WCHAR expected[] = L"NexaOS-\x00e9-\x6d4b\x8bd5";
    WCHAR actual[128] = {0};

    if (!SetEnvironmentVariableW(variable_name, expected)) {
        return fail_win32("SetEnvironmentVariableW");
    }
    DWORD length = GetEnvironmentVariableW(
        variable_name, actual, (DWORD)(sizeof(actual) / sizeof(actual[0]))
    );
    BOOL removed = SetEnvironmentVariableW(variable_name, NULL);
    if (!removed) {
        return fail_win32("SetEnvironmentVariableW(remove)");
    }
    if (length != (DWORD)(sizeof(expected) / sizeof(expected[0]) - 1)
        || wcscmp(actual, expected) != 0) {
        fprintf(stderr, "Unicode environment variable round-trip did not match\n");
        return 0;
    }
    return 1;
}

static int test_waitable_timer_and_thread_local_storage(void) {
    DWORD slot = TlsAlloc();
    if (slot == TLS_OUT_OF_INDEXES) {
        return fail_win32("TlsAlloc");
    }
    LPVOID expected = (LPVOID)(ULONG_PTR)0x4e455841UL;
    BOOL tls_ok = TlsSetValue(slot, expected)
        && TlsGetValue(slot) == expected
        && TlsSetValue(slot, NULL)
        && TlsGetValue(slot) == NULL;
    BOOL tls_freed = TlsFree(slot);
    if (!tls_ok || !tls_freed) {
        return fail_win32("TLS allocation/set/get/free");
    }

    HANDLE timer = CreateWaitableTimerW(NULL, TRUE, NULL);
    if (timer == NULL) {
        return fail_win32("CreateWaitableTimerW");
    }
    LARGE_INTEGER due_time;
    due_time.QuadPart = -200000LL; /* 20 ms relative timeout in 100 ns units. */
    BOOL armed = SetWaitableTimer(timer, &due_time, 0, NULL, NULL, FALSE);
    DWORD wait_result = armed ? WaitForSingleObject(timer, 5000) : WAIT_FAILED;
    if (wait_result != WAIT_OBJECT_0) {
        DWORD error = GetLastError();
        CancelWaitableTimer(timer);
        CloseHandle(timer);
        if (!armed) {
            fprintf(stderr, "SetWaitableTimer failed (Win32 error %lu)\n",
                    (unsigned long)error);
        } else {
            fprintf(stderr, "Waitable timer did not signal (wait result %lu)\n",
                    (unsigned long)wait_result);
        }
        return 0;
    }
    if (!CancelWaitableTimer(timer)) {
        CloseHandle(timer);
        return fail_win32("CancelWaitableTimer");
    }
    CloseHandle(timer);
    return 1;
}


static int test_cng_sha256(void) {
    static const UCHAR input[] = "abc";
    static const UCHAR expected[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    PUCHAR hash_object = NULL;
    UCHAR actual[sizeof(expected)] = {0};
    ULONG object_length = 0;
    ULONG hash_length = 0;
    ULONG returned = 0;
    NTSTATUS status = BCryptOpenAlgorithmProvider(
        &algorithm, BCRYPT_SHA256_ALGORITHM, NULL, 0
    );
    if (!BCRYPT_SUCCESS(status)) {
        fprintf(stderr, "BCryptOpenAlgorithmProvider(SHA256) failed (NTSTATUS 0x%08lx)\n",
                (unsigned long)status);
        return 0;
    }

    status = BCryptGetProperty(
        algorithm, BCRYPT_OBJECT_LENGTH, (PUCHAR)&object_length,
        (ULONG)sizeof(object_length), &returned, 0
    );
    if (!BCRYPT_SUCCESS(status) || returned != sizeof(object_length)
        || object_length == 0 || object_length > 1024 * 1024) {
        fprintf(stderr, "BCryptGetProperty(ObjectLength) failed or returned invalid data\n");
        BCryptCloseAlgorithmProvider(algorithm, 0);
        return 0;
    }
    returned = 0;
    status = BCryptGetProperty(
        algorithm, BCRYPT_HASH_LENGTH, (PUCHAR)&hash_length,
        (ULONG)sizeof(hash_length), &returned, 0
    );
    if (!BCRYPT_SUCCESS(status) || returned != sizeof(hash_length)
        || hash_length != sizeof(expected)) {
        fprintf(stderr, "BCryptGetProperty(HashLength) failed or returned unexpected SHA-256 length\n");
        BCryptCloseAlgorithmProvider(algorithm, 0);
        return 0;
    }

    hash_object = (PUCHAR)HeapAlloc(
        GetProcessHeap(), HEAP_ZERO_MEMORY, (SIZE_T)object_length
    );
    if (hash_object == NULL) {
        BCryptCloseAlgorithmProvider(algorithm, 0);
        return fail_win32("HeapAlloc(CNG hash object)");
    }
    status = BCryptCreateHash(
        algorithm, &hash, hash_object, object_length, NULL, 0, 0
    );
    if (BCRYPT_SUCCESS(status)) {
        status = BCryptHashData(hash, (PUCHAR)input, (ULONG)(sizeof(input) - 1), 0);
    }
    if (BCRYPT_SUCCESS(status)) {
        status = BCryptFinishHash(hash, actual, (ULONG)sizeof(actual), 0);
    }

    if (hash != NULL) BCryptDestroyHash(hash);
    HeapFree(GetProcessHeap(), 0, hash_object);
    BCryptCloseAlgorithmProvider(algorithm, 0);
    if (!BCRYPT_SUCCESS(status)) {
        fprintf(stderr, "CNG SHA-256 operation failed (NTSTATUS 0x%08lx)\n",
                (unsigned long)status);
        return 0;
    }
    if (memcmp(actual, expected, sizeof(expected)) != 0) {
        fprintf(stderr, "CNG SHA-256 returned an incorrect digest\n");
        return 0;
    }
    return 1;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--child") == 0) {
        return 23;
    }
    if (!test_file_io() || !test_unicode_file_and_memory_mapping()
        || !test_unicode_environment()
        || !test_registry() || !test_thread_synchronization()
        || !test_waitable_timer_and_thread_local_storage()
        || !test_cng_sha256() || !test_process_creation()) {
        return 1;
    }
    puts(API_SUCCESS_MARKER);
    fflush(stdout);
    return 0;
}

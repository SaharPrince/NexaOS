#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#ifndef WINVER
#define WINVER 0x0601
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsvc.h>
#include <stdio.h>
#include <wchar.h>

#define SERVICE_NAME L"NexaOSCompatFixtureService"
#define SERVICE_DISPLAY_NAME L"NexaOS Compatibility Fixture Service"
#define SERVICE_ARGUMENT L"--service"
#define SERVICE_WAIT_MS 15000u
#define CONFIG_LIMIT (64u * 1024u)

static SERVICE_STATUS_HANDLE g_status_handle;
static SERVICE_STATUS g_status;
static HANDLE g_stop_event;

static BOOL publish_status(DWORD state, DWORD controls, DWORD win32_exit_code) {
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = state;
    g_status.dwControlsAccepted = controls;
    g_status.dwWin32ExitCode = win32_exit_code;
    g_status.dwServiceSpecificExitCode = 0;
    g_status.dwCheckPoint =
        (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING) ? 1u : 0u;
    g_status.dwWaitHint =
        (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING) ? 10000u : 0u;
    return g_status_handle != NULL && SetServiceStatus(g_status_handle, &g_status);
}

static DWORD WINAPI service_control_handler(
    DWORD control, DWORD event_type, LPVOID event_data, LPVOID context
) {
    (void)event_type;
    (void)event_data;
    (void)context;

    if (control == SERVICE_CONTROL_STOP) {
        if (g_stop_event == NULL) {
            return ERROR_SERVICE_CANNOT_ACCEPT_CTRL;
        }
        if (!publish_status(SERVICE_STOP_PENDING, 0, NO_ERROR)) {
            return GetLastError();
        }
        if (!SetEvent(g_stop_event)) {
            return GetLastError();
        }
        return NO_ERROR;
    }
    if (control == SERVICE_CONTROL_INTERROGATE) {
        return NO_ERROR;
    }
    return ERROR_CALL_NOT_IMPLEMENTED;
}

static VOID WINAPI fixture_service_main(DWORD argc, LPWSTR *argv) {
    DWORD wait_result;
    (void)argc;
    (void)argv;

    g_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (g_stop_event == NULL) {
        return;
    }

    g_status_handle = RegisterServiceCtrlHandlerExW(
        SERVICE_NAME, service_control_handler, NULL
    );
    if (g_status_handle == NULL) {
        CloseHandle(g_stop_event);
        g_stop_event = NULL;
        return;
    }

    if (!publish_status(SERVICE_START_PENDING, 0, NO_ERROR) ||
        !publish_status(SERVICE_RUNNING, SERVICE_ACCEPT_STOP, NO_ERROR)) {
        (void)publish_status(SERVICE_STOPPED, 0, GetLastError());
        CloseHandle(g_stop_event);
        g_stop_event = NULL;
        return;
    }

    wait_result = WaitForSingleObject(g_stop_event, SERVICE_WAIT_MS);
    if (wait_result == WAIT_OBJECT_0) {
        (void)publish_status(SERVICE_STOPPED, 0, NO_ERROR);
    } else if (wait_result == WAIT_FAILED) {
        (void)publish_status(SERVICE_STOPPED, 0, GetLastError());
    } else {
        (void)publish_status(SERVICE_STOPPED, 0, ERROR_SERVICE_REQUEST_TIMEOUT);
    }

    CloseHandle(g_stop_event);
    g_stop_event = NULL;
}

static int report_failure(const wchar_t *operation, DWORD error) {
    fwprintf(stderr, L"FAIL: SCM %ls failed (Win32 error %lu)\n",
             operation, (unsigned long)error);
    return 1;
}

static BOOL query_service_status(SC_HANDLE service, SERVICE_STATUS_PROCESS *status) {
    DWORD bytes_needed = 0;
    return QueryServiceStatusEx(
        service, SC_STATUS_PROCESS_INFO, (LPBYTE)status,
        (DWORD)sizeof(*status), &bytes_needed
    );
}

static BOOL wait_for_state(
    SC_HANDLE service, DWORD wanted_state, DWORD timeout_ms,
    SERVICE_STATUS_PROCESS *last_status
) {
    DWORD elapsed = 0;
    while (elapsed <= timeout_ms) {
        if (!query_service_status(service, last_status)) {
            return FALSE;
        }
        if (last_status->dwCurrentState == wanted_state) {
            return TRUE;
        }
        if (last_status->dwCurrentState == SERVICE_STOPPED &&
            wanted_state != SERVICE_STOPPED) {
            SetLastError(ERROR_SERVICE_NOT_ACTIVE);
            return FALSE;
        }
        Sleep(100);
        elapsed += 100;
    }
    SetLastError(ERROR_TIMEOUT);
    return FALSE;
}

static void best_effort_cleanup(SC_HANDLE manager, SC_HANDLE service, BOOL created) {
    SERVICE_STATUS_PROCESS status;
    SERVICE_STATUS ignored;
    DWORD i;

    if (service == NULL) {
        return;
    }

    if (created && query_service_status(service, &status) &&
        status.dwCurrentState != SERVICE_STOPPED) {
        (void)ControlService(service, SERVICE_CONTROL_STOP, &ignored);
        for (i = 0; i < 100; ++i) {
            if (!query_service_status(service, &status) ||
                status.dwCurrentState == SERVICE_STOPPED) {
                break;
            }
            Sleep(100);
        }
    }
    if (created) {
        (void)DeleteService(service);
    }
    CloseServiceHandle(service);
    (void)manager;
}

static int run_service_controller(void) {
    SC_HANDLE manager = NULL;
    SC_HANDLE service = NULL;
    LPQUERY_SERVICE_CONFIGW config = NULL;
    SERVICE_STATUS_PROCESS status;
    SERVICE_STATUS control_status;
    WCHAR module_path[32768];
    WCHAR command_line[65536];
    DWORD module_length;
    DWORD config_bytes = 0;
    DWORD error;
    int result = 1;
    BOOL service_created = FALSE;
    BOOL service_deleted = FALSE;
    BOOL unsupported = FALSE;

    module_length = GetModuleFileNameW(NULL, module_path, (DWORD)(sizeof(module_path) / sizeof(module_path[0])));
    if (module_length == 0 || module_length >= (DWORD)(sizeof(module_path) / sizeof(module_path[0]))) {
        return report_failure(L"GetModuleFileNameW", GetLastError());
    }
    if (_snwprintf(command_line, sizeof(command_line) / sizeof(command_line[0]),
                   L"\"%ls\" %ls", module_path, SERVICE_ARGUMENT) < 0) {
        return report_failure(L"service command-line construction", ERROR_INSUFFICIENT_BUFFER);
    }

    manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE);
    if (manager == NULL) {
        error = GetLastError();
        if (error == ERROR_CALL_NOT_IMPLEMENTED) {
            unsupported = TRUE;
            result = 0;
            goto cleanup;
        }
        result = report_failure(L"OpenSCManagerW(create)", error);
        goto cleanup;
    }

    service = CreateServiceW(
        manager, SERVICE_NAME, SERVICE_DISPLAY_NAME,
        SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_START |
            SERVICE_STOP | DELETE,
        SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_IGNORE,
        command_line, NULL, NULL, NULL, NULL, NULL
    );
    if (service == NULL) {
        error = GetLastError();
        if (error == ERROR_CALL_NOT_IMPLEMENTED) {
            unsupported = TRUE;
            result = 0;
            goto cleanup;
        }
        result = report_failure(L"CreateServiceW", error);
        goto cleanup;
    }
    service_created = TRUE;

    SetLastError(ERROR_SUCCESS);
    if (QueryServiceConfigW(service, NULL, 0, &config_bytes)) {
        result = report_failure(L"QueryServiceConfigW(size)", ERROR_INVALID_DATA);
        goto cleanup;
    }
    error = GetLastError();
    if (error == ERROR_CALL_NOT_IMPLEMENTED) {
        unsupported = TRUE;
        result = 0;
        goto cleanup;
    }
    if (error != ERROR_INSUFFICIENT_BUFFER ||
        config_bytes == 0 || config_bytes > CONFIG_LIMIT) {
        result = report_failure(L"QueryServiceConfigW(size)", error);
        goto cleanup;
    }

    config = (LPQUERY_SERVICE_CONFIGW)HeapAlloc(
        GetProcessHeap(), HEAP_ZERO_MEMORY, config_bytes
    );
    if (config == NULL) {
        result = report_failure(L"service configuration allocation", ERROR_NOT_ENOUGH_MEMORY);
        goto cleanup;
    }
    if (!QueryServiceConfigW(service, config, config_bytes, &config_bytes)) {
        error = GetLastError();
        if (error == ERROR_CALL_NOT_IMPLEMENTED) {
            unsupported = TRUE;
            result = 0;
        } else {
            result = report_failure(L"QueryServiceConfigW(data)", error);
        }
        goto cleanup;
    }
    if (config->dwServiceType != SERVICE_WIN32_OWN_PROCESS ||
        config->dwStartType != SERVICE_DEMAND_START ||
        config->lpBinaryPathName == NULL ||
        wcsstr(config->lpBinaryPathName, SERVICE_ARGUMENT) == NULL) {
        fwprintf(stderr, L"FAIL: SCM returned unexpected service configuration\n");
        result = 1;
        goto cleanup;
    }
    HeapFree(GetProcessHeap(), 0, config);
    config = NULL;

    if (!StartServiceW(service, 0, NULL)) {
        error = GetLastError();
        if (error == ERROR_CALL_NOT_IMPLEMENTED) {
            unsupported = TRUE;
            result = 0;
        } else {
            result = report_failure(L"StartServiceW", error);
        }
        goto cleanup;
    }
    if (!wait_for_state(service, SERVICE_RUNNING, SERVICE_WAIT_MS, &status)) {
        result = report_failure(L"wait for SERVICE_RUNNING", GetLastError());
        goto cleanup;
    }

    if (!ControlService(service, SERVICE_CONTROL_STOP, &control_status)) {
        error = GetLastError();
        if (error == ERROR_CALL_NOT_IMPLEMENTED) {
            unsupported = TRUE;
            result = 0;
        } else {
            result = report_failure(L"ControlService(STOP)", error);
        }
        goto cleanup;
    }
    if (!wait_for_state(service, SERVICE_STOPPED, SERVICE_WAIT_MS, &status)) {
        result = report_failure(L"wait for SERVICE_STOPPED", GetLastError());
        goto cleanup;
    }

    if (!DeleteService(service)) {
        error = GetLastError();
        if (error == ERROR_CALL_NOT_IMPLEMENTED) {
            unsupported = TRUE;
            result = 0;
        } else {
            result = report_failure(L"DeleteService", error);
        }
        goto cleanup;
    }
    service_deleted = TRUE;
    CloseServiceHandle(service);
    service = NULL;

    {
        BOOL deletion_verified = FALSE;
        DWORD elapsed = 0;
        while (elapsed <= 5000u) {
            SetLastError(ERROR_SUCCESS);
            service = OpenServiceW(manager, SERVICE_NAME, SERVICE_QUERY_STATUS);
            if (service == NULL) {
                error = GetLastError();
                if (error == ERROR_SERVICE_DOES_NOT_EXIST) {
                    deletion_verified = TRUE;
                    break;
                }
                if (error != ERROR_SERVICE_MARKED_FOR_DELETE) {
                    result = report_failure(L"verify service deletion", error);
                    goto cleanup;
                }
            } else {
                CloseServiceHandle(service);
                service = NULL;
            }
            Sleep(100);
            elapsed += 100;
        }
        if (!deletion_verified) {
            result = report_failure(L"wait for service deletion", ERROR_TIMEOUT);
            goto cleanup;
        }
    }

    result = 0;

cleanup:
    if (config != NULL) {
        HeapFree(GetProcessHeap(), 0, config);
    }
    if (service != NULL) {
        best_effort_cleanup(manager, service, service_created && !service_deleted);
        service = NULL;
    }
    if (manager != NULL) {
        CloseServiceHandle(manager);
    }
    if (unsupported) {
        puts("NEXAOS_SCM_USER_SERVICE_LIFECYCLE_UNSUPPORTED");
        return 0;
    }
    if (result == 0) {
        puts("NEXAOS_SCM_USER_SERVICE_LIFECYCLE_OK");
        return 0;
    }
    return result;
}

int main(void) {
    SERVICE_TABLE_ENTRYW service_table[] = {
        { (LPWSTR)SERVICE_NAME, fixture_service_main },
        { NULL, NULL }
    };

    if (wcsstr(GetCommandLineW(), SERVICE_ARGUMENT) != NULL) {
        if (!StartServiceCtrlDispatcherW(service_table)) {
            DWORD error = GetLastError();
            fwprintf(stderr, L"FAIL: StartServiceCtrlDispatcherW (Win32 error %lu)\n",
                     (unsigned long)error);
            return 1;
        }
        return 0;
    }

    return run_service_controller();
}

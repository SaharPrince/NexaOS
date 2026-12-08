#define WIN32_LEAN_AND_MEAN
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#ifndef WINVER
#define WINVER 0x0601
#endif
#include <windows.h>
#include <winsvc.h>
#include <stdio.h>

#define SCM_MARKER "NEXAOS_SCM_READONLY_ENUMERATION_OK"
#define MAX_ENUM_BYTES (1024u * 1024u)

int main(void) {
    SC_HANDLE manager = NULL;
    ENUM_SERVICE_STATUS_PROCESSW *services = NULL;
    DWORD bytes_needed = 0;
    DWORD services_returned = 0;
    DWORD resume_handle = 0;
    DWORD error;
    DWORD i;
    BOOL enumerated;
    BOOL queried_service = FALSE;
    int result = 1;

    manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    if (manager == NULL) {
        fprintf(stderr, "OpenSCManagerW(read-only) failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }

    enumerated = EnumServicesStatusExW(
        manager, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
        NULL, 0, &bytes_needed, &services_returned, &resume_handle, NULL
    );
    error = enumerated ? ERROR_SUCCESS : GetLastError();
    if (!enumerated && error != ERROR_MORE_DATA) {
        fprintf(stderr, "EnumServicesStatusExW(size) failed (Win32 error %lu)\n",
                (unsigned long)error);
        goto cleanup;
    }

    if (bytes_needed > MAX_ENUM_BYTES) {
        fprintf(stderr, "SCM enumeration exceeded the %u-byte fixture bound\n",
                (unsigned int)MAX_ENUM_BYTES);
        goto cleanup;
    }

    if (bytes_needed != 0) {
        services = (ENUM_SERVICE_STATUS_PROCESSW *)HeapAlloc(
            GetProcessHeap(), HEAP_ZERO_MEMORY, bytes_needed
        );
        if (services == NULL) {
            fprintf(stderr, "HeapAlloc(SCM enumeration) failed\n");
            goto cleanup;
        }

        resume_handle = 0;
        if (!EnumServicesStatusExW(
                manager, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                (LPBYTE)services, bytes_needed, &bytes_needed,
                &services_returned, &resume_handle, NULL)) {
            fprintf(stderr, "EnumServicesStatusExW(data) failed (Win32 error %lu)\n",
                    (unsigned long)GetLastError());
            goto cleanup;
        }

        for (i = 0; i < services_returned; ++i) {
            SC_HANDLE service = OpenServiceW(
                manager, services[i].lpServiceName, SERVICE_QUERY_STATUS
            );
            if (service != NULL) {
                SERVICE_STATUS_PROCESS status;
                DWORD status_bytes = 0;
                BOOL status_ok = QueryServiceStatusEx(
                    service, SC_STATUS_PROCESS_INFO, (LPBYTE)&status,
                    sizeof(status), &status_bytes
                );
                DWORD status_error = status_ok ? ERROR_SUCCESS : GetLastError();
                CloseServiceHandle(service);
                /* pcbBytesNeeded is defined for insufficient-buffer failure;
                   its value is unspecified when QueryServiceStatusEx succeeds.
                   Do not treat a zero/stale value as a short-buffer failure. */
                if (!status_ok) {
                    fprintf(stderr, "QueryServiceStatusEx failed (Win32 error %lu)\n",
                            (unsigned long)status_error);
                    goto cleanup;
                }
                queried_service = TRUE;
                break;
            }
        }
    }

    /* Empty service databases are valid; if entries exist, at least one
       queryable service must expose a well-formed status record. */
    if (services_returned != 0 && !queried_service) {
        fprintf(stderr, "SCM enumerated services but none exposed queryable status\n");
        goto cleanup;
    }

    printf("SCM read-only enumeration: %lu service entries; queryable status: %s\n",
           (unsigned long)services_returned, queried_service ? "yes" : "not applicable");
    result = 0;

cleanup:
    if (services != NULL) HeapFree(GetProcessHeap(), 0, services);
    if (manager != NULL) CloseServiceHandle(manager);
    if (result == 0) {
        puts(SCM_MARKER);
        fflush(stdout);
    }
    return result;
}

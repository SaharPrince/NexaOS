#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define _WIN32_WINNT 0x0600

#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <string.h>

static const char *view_name(REGSAM view) {
    if (view & KEY_WOW64_32KEY) return "wow64-32";
    if (view & KEY_WOW64_64KEY) return "wow64-64";
    return "process-default";
}

static LONG read_string(
    HKEY key,
    const char *value_name,
    char *value,
    DWORD value_size,
    const char *label
) {
    DWORD type = 0;
    DWORD size = value_size;
    LONG status;

    ZeroMemory(value, value_size);
    status = RegQueryValueExA(key, value_name, NULL, &type, (BYTE *)value, &size);
    if (status != ERROR_SUCCESS) {
        printf("REG_VALUE label=%s status=%ld\n", label, status);
        return status;
    }
    if (type != REG_SZ && type != REG_EXPAND_SZ) {
        printf("REG_VALUE label=%s unexpected_type=%lu\n", label, (unsigned long)type);
        return ERROR_INVALID_DATATYPE;
    }

    value[value_size - 1] = '\0';
    printf("REG_VALUE label=%s value=%s\n", label, value);
    return ERROR_SUCCESS;
}

static void inspect_local_service_buffer(HKEY key, const char *label) {
    WCHAR guid_sized_buffer[39];
    DWORD type = 0;
    DWORD size = (DWORD)sizeof(guid_sized_buffer);
    LONG status;

    ZeroMemory(guid_sized_buffer, sizeof(guid_sized_buffer));
    status = RegQueryValueExW(
        key,
        L"LocalService",
        NULL,
        &type,
        (BYTE *)guid_sized_buffer,
        &size
    );

    printf(
        "LOCAL_SERVICE_FIXED_BUFFER label=%s capacity_chars=39 capacity_bytes=%lu status=%ld returned_type=%lu reported_bytes=%lu\n",
        label,
        (unsigned long)sizeof(guid_sized_buffer),
        status,
        (unsigned long)type,
        (unsigned long)size
    );

    type = 0;
    size = 0;
    status = RegQueryValueExW(key, L"LocalService", NULL, &type, NULL, &size);
    printf(
        "LOCAL_SERVICE_SIZE_QUERY label=%s status=%ld type=%lu required_bytes=%lu required_chars=%lu\n",
        label,
        status,
        (unsigned long)type,
        (unsigned long)size,
        (unsigned long)(size / sizeof(WCHAR))
    );
    if (status != ERROR_SUCCESS || size == 0) return;

    {
        BYTE *buffer = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size);
        if (buffer == NULL) {
            printf("LOCAL_SERVICE_DYNAMIC_READ label=%s status=heap_alloc_failed\n", label);
            return;
        }

        status = RegQueryValueExW(key, L"LocalService", NULL, &type, buffer, &size);
        printf(
            "LOCAL_SERVICE_DYNAMIC_READ label=%s status=%ld type=%lu bytes=%lu value=%ls\n",
            label,
            status,
            (unsigned long)type,
            (unsigned long)size,
            status == ERROR_SUCCESS && type == REG_SZ ? (const WCHAR *)buffer : L"<unavailable>"
        );
        HeapFree(GetProcessHeap(), 0, buffer);
    }
}

static void inspect_service(const char *service_name, const char *label) {
    SC_HANDLE manager;
    SC_HANDLE service;
    SERVICE_STATUS_PROCESS status;
    DWORD bytes_needed = 0;

    manager = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (manager == NULL) {
        printf("SERVICE label=%s manager_open_error=%lu\n",
               label, (unsigned long)GetLastError());
        return;
    }

    service = OpenServiceA(manager, service_name, SERVICE_QUERY_STATUS);
    if (service == NULL) {
        printf("SERVICE label=%s name=%s open_error=%lu\n",
               label, service_name, (unsigned long)GetLastError());
        CloseServiceHandle(manager);
        return;
    }

    ZeroMemory(&status, sizeof(status));
    if (!QueryServiceStatusEx(
            service,
            SC_STATUS_PROCESS_INFO,
            (BYTE *)&status,
            (DWORD)sizeof(status),
            &bytes_needed)) {
        printf("SERVICE label=%s name=%s query_error=%lu\n",
               label, service_name, (unsigned long)GetLastError());
    } else {
        printf(
            "SERVICE label=%s name=%s state=%lu win32_exit=%lu service_exit=%lu pid=%lu\n",
            label,
            service_name,
            (unsigned long)status.dwCurrentState,
            (unsigned long)status.dwWin32ExitCode,
            (unsigned long)status.dwServiceSpecificExitCode,
            (unsigned long)status.dwProcessId
        );
    }

    CloseServiceHandle(service);
    CloseServiceHandle(manager);
}

static void inspect_one_view(
    const char *clsid_ascii,
    const char *label,
    REGSAM view
) {
    char path[256];
    char appid[128] = "";
    char service_name[256] = "";
    HKEY clsid_key = NULL;
    HKEY appid_key = NULL;
    LONG status;
    char key_label[160];

    printf("\n--- REGISTRY VIEW %s / %s ---\n", label, view_name(view));

    if (snprintf(path, sizeof(path), "CLSID\\%s", clsid_ascii) < 0) {
        printf("REG_KEY label=%s view=%s error=path_format\n", label, view_name(view));
        return;
    }

    status = RegOpenKeyExA(HKEY_CLASSES_ROOT, path, 0, KEY_READ | view, &clsid_key);
    printf("REG_KEY label=%s view=%s path=HKCR\\%s status=%ld\n",
           label, view_name(view), path, status);
    if (status != ERROR_SUCCESS) return;

    snprintf(key_label, sizeof(key_label), "%s.%s.CLSID.AppID", label, view_name(view));
    status = read_string(clsid_key, "AppID", appid, (DWORD)sizeof(appid), key_label);
    RegCloseKey(clsid_key);
    if (status != ERROR_SUCCESS || appid[0] == '\0') return;

    if (snprintf(path, sizeof(path), "AppID\\%s", appid) < 0) return;
    status = RegOpenKeyExA(HKEY_CLASSES_ROOT, path, 0, KEY_READ | view, &appid_key);
    printf("APPID_KEY label=%s view=%s path=HKCR\\%s status=%ld\n",
           label, view_name(view), path, status);
    if (status != ERROR_SUCCESS) return;

    snprintf(key_label, sizeof(key_label), "%s.%s.AppID.LocalService",
             label, view_name(view));
    inspect_local_service_buffer(appid_key, key_label);
    if (read_string(appid_key, "LocalService", service_name,
                     (DWORD)sizeof(service_name), key_label) == ERROR_SUCCESS &&
        service_name[0] != '\0') {
        inspect_service(service_name, label);
    }

    snprintf(key_label, sizeof(key_label), "%s.%s.AppID.ServiceParameters",
             label, view_name(view));
    read_string(appid_key, "ServiceParameters", service_name,
                (DWORD)sizeof(service_name), key_label);

    RegCloseKey(appid_key);
}

static void probe_clsid(
    const wchar_t *clsid_text,
    const char *clsid_ascii,
    const char *label
) {
    CLSID clsid;
    HRESULT hr;

    printf("\n=== COM PROBE %s ===\n", label);
    hr = CLSIDFromString((LPOLESTR)clsid_text, &clsid);
    printf("CLSID_PARSE label=%s hr=0x%08lx\n", label, (unsigned long)hr);
    if (FAILED(hr)) return;

    inspect_one_view(clsid_ascii, label, 0);
    inspect_one_view(clsid_ascii, label, KEY_WOW64_32KEY);
    inspect_one_view(clsid_ascii, label, KEY_WOW64_64KEY);

    {
        IUnknown *instance = NULL;
        hr = CoCreateInstance(
            &clsid,
            NULL,
            CLSCTX_LOCAL_SERVER,
            &IID_IUnknown,
            (void **)&instance
        );
#if defined(_WIN64)
        printf("COCREATEINSTANCE process=x64 label=%s context=LOCAL_SERVER hr=0x%08lx instance=%s\n",
#else
        printf("COCREATEINSTANCE process=x86 label=%s context=LOCAL_SERVER hr=0x%08lx instance=%s\n",
#endif
               label,
               (unsigned long)hr,
               instance != NULL ? "present" : "null");
        if (instance != NULL) IUnknown_Release(instance);
    }
}

int main(void) {
    HRESULT init_hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    SYSTEM_INFO info;
    GetNativeSystemInfo(&info);

#if defined(_WIN64)
    printf("PROCESS_ARCH=x64\n");
#else
    printf("PROCESS_ARCH=x86\n");
#endif
    printf("NATIVE_PROCESSOR_ARCH=%u\n", (unsigned int)info.wProcessorArchitecture);
    printf("COM_INITIALIZE hr=0x%08lx\n", (unsigned long)init_hr);

    probe_clsid(
        L"{8018F647-BF07-55BB-82BE-A2D7049F7CE4}",
        "{8018F647-BF07-55BB-82BE-A2D7049F7CE4}",
        "GoogleUpdaterSystemClass"
    );
    probe_clsid(
        L"{4B0E051D-1299-582C-BD97-9FDA419030B1}",
        "{4B0E051D-1299-582C-BD97-9FDA419030B1}",
        "GoogleUpdaterInternalSystemClass"
    );

    if (SUCCEEDED(init_hr)) CoUninitialize();
    return 0;
}

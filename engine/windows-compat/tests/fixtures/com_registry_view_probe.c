#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define _WIN32_WINNT 0x0600

#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <string.h>

static void print_registry_string(HKEY key, const char *value_name, const char *label) {
    char value[2048] = "";
    DWORD type = 0;
    DWORD size = (DWORD)sizeof(value);
    LONG status = RegQueryValueExA(key, value_name, NULL, &type, (BYTE *)value, &size);

    if (status != ERROR_SUCCESS) {
        printf("REG_VALUE label=%s status=%ld\n", label, status);
        return;
    }
    if (type != REG_SZ && type != REG_EXPAND_SZ) {
        printf("REG_VALUE label=%s unexpected_type=%lu\n", label, (unsigned long)type);
        return;
    }
    value[sizeof(value) - 1] = '\0';
    printf("REG_VALUE label=%s value=%s\n", label, value);
}

static LONG read_registry_string(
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

static void inspect_service(const char *service_name, const char *label) {
    SC_HANDLE manager;
    SC_HANDLE service;
    SERVICE_STATUS_PROCESS status;
    DWORD bytes_needed = 0;
    DWORD error;

    manager = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (manager == NULL) {
        printf("SERVICE label=%s manager_open_error=%lu\n",
               label, (unsigned long)GetLastError());
        return;
    }

    service = OpenServiceA(manager, service_name, SERVICE_QUERY_STATUS);
    if (service == NULL) {
        error = GetLastError();
        printf("SERVICE label=%s name=%s open_error=%lu\n",
               label, service_name, (unsigned long)error);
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
        error = GetLastError();
        printf("SERVICE label=%s name=%s query_error=%lu\n",
               label, service_name, (unsigned long)error);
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

static void inspect_clsid(const wchar_t *clsid_text, const char *clsid_ascii, const char *label) {
    CLSID clsid;
    HRESULT hr;
    IUnknown *instance = NULL;
    HKEY clsid_key = NULL;
    HKEY appid_key = NULL;
    char subkey[256];
    char appid[128] = "";
    char service_name[256] = "";
    LONG status;

    printf("\n=== COM PROBE %s ===\n", label);

    hr = CLSIDFromString((LPOLESTR)clsid_text, &clsid);
    printf("CLSID_PARSE label=%s hr=0x%08lx\n", label, (unsigned long)hr);
    if (FAILED(hr)) return;

    if (snprintf(subkey, sizeof(subkey), "CLSID\\%s", clsid_ascii) < 0) {
        printf("CLSID_KEY label=%s status=path_format_error\n", label);
        return;
    }

    status = RegOpenKeyExA(HKEY_CLASSES_ROOT, subkey, 0, KEY_READ, &clsid_key);
    printf("REG_KEY label=%s path=HKCR\\%s status=%ld\n", label, subkey, status);
    if (status == ERROR_SUCCESS) {
        print_registry_string(clsid_key, NULL, "CLSID.default");
        status = read_registry_string(clsid_key, "AppID", appid, (DWORD)sizeof(appid), "CLSID.AppID");
        RegCloseKey(clsid_key);
        clsid_key = NULL;
    }

    if (status == ERROR_SUCCESS && appid[0] != '\0') {
        if (snprintf(subkey, sizeof(subkey), "AppID\\%s", appid) >= 0) {
            status = RegOpenKeyExA(HKEY_CLASSES_ROOT, subkey, 0, KEY_READ, &appid_key);
            printf("APPID_KEY label=%s path=HKCR\\%s status=%ld\n", label, subkey, status);
            if (status == ERROR_SUCCESS) {
                print_registry_string(appid_key, NULL, "AppID.default");
                print_registry_string(appid_key, "ServiceParameters", "AppID.ServiceParameters");
                if (read_registry_string(
                        appid_key,
                        "LocalService",
                        service_name,
                        (DWORD)sizeof(service_name),
                        "AppID.LocalService") == ERROR_SUCCESS &&
                    service_name[0] != '\0') {
                    inspect_service(service_name, label);
                }
                RegCloseKey(appid_key);
            }
        }
    }

    /* This explicit path is diagnostic only; COM activation below uses the
       process's normal 32-bit HKCR view, as the x86 updater does. */
    if (snprintf(subkey, sizeof(subkey), "Wow6432Node\\CLSID\\%s", clsid_ascii) >= 0) {
        HKEY explicit_view = NULL;
        status = RegOpenKeyExA(HKEY_CLASSES_ROOT, subkey, 0, KEY_READ, &explicit_view);
        printf("REG_KEY label=%s path=HKCR\\%s status=%ld\n", "explicit-Wow6432Node", subkey, status);
        if (status == ERROR_SUCCESS) RegCloseKey(explicit_view);
    }

    hr = CoCreateInstance(&clsid, NULL, CLSCTX_LOCAL_SERVER, &IID_IUnknown, (void **)&instance);
    printf("COCREATEINSTANCE label=%s context=LOCAL_SERVER hr=0x%08lx instance=%s\n",
           label, (unsigned long)hr, instance != NULL ? "present" : "null");
    if (instance != NULL) IUnknown_Release(instance);
}

int main(void) {
    HRESULT init_hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    printf("PROCESS_ARCH=x86\n");
    printf("COM_INITIALIZE hr=0x%08lx\n", (unsigned long)init_hr);

    inspect_clsid(
        L"{8018F647-BF07-55BB-82BE-A2D7049F7CE4}",
        "{8018F647-BF07-55BB-82BE-A2D7049F7CE4}",
        "GoogleUpdaterSystemClass"
    );
    inspect_clsid(
        L"{4B0E051D-1299-582C-BD97-9FDA419030B1}",
        "{4B0E051D-1299-582C-BD97-9FDA419030B1}",
        "GoogleUpdaterInternalSystemClass"
    );

    if (SUCCEEDED(init_hr)) CoUninitialize();
    return 0;
}

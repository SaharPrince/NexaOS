#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define _WIN32_WINNT 0x0600

#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <string.h>

static void print_registry_string(HKEY key, const char *value_name, const char *label) {
    char value[2048];
    DWORD type = 0;
    DWORD size = (DWORD)sizeof(value);
    LONG status = RegQueryValueExA(
        key,
        value_name,
        NULL,
        &type,
        (BYTE *)value,
        &size
    );

    if (status != ERROR_SUCCESS) {
        printf("REG_VALUE label=%s status=%ld\n", label, status);
        return;
    }
    if (type != REG_SZ && type != REG_EXPAND_SZ) {
        printf("REG_VALUE label=%s status=unexpected_type type=%lu\n", label, (unsigned long)type);
        return;
    }
    value[sizeof(value) - 1] = '\0';
    printf("REG_VALUE label=%s value=%s\n", label, value);
}

static void inspect_registry_key(const char *subkey, const char *label) {
    HKEY key = NULL;
    LONG status = RegOpenKeyExA(HKEY_CLASSES_ROOT, subkey, 0, KEY_READ, &key);
    printf("REG_KEY label=%s path=HKCR\\%s status=%ld\n", label, subkey, status);
    if (status != ERROR_SUCCESS) return;

    print_registry_string(key, NULL, "default");
    print_registry_string(key, "AppID", "AppID");
    print_registry_string(key, "LocalServer32", "LocalServer32");
    RegCloseKey(key);
}

static void inspect_appid(const char *appid, const char *label) {
    char subkey[256];
    HKEY key = NULL;
    LONG status;

    if (snprintf(subkey, sizeof(subkey), "AppID\\%s", appid) < 0) {
        printf("APPID label=%s status=path_format_error\n", label);
        return;
    }

    status = RegOpenKeyExA(HKEY_CLASSES_ROOT, subkey, 0, KEY_READ, &key);
    printf("APPID_KEY label=%s path=HKCR\\%s status=%ld\n", label, subkey, status);
    if (status != ERROR_SUCCESS) return;

    print_registry_string(key, NULL, "AppID.default");
    print_registry_string(key, "LocalService", "AppID.LocalService");
    print_registry_string(key, "ServiceParameters", "AppID.ServiceParameters");
    RegCloseKey(key);
}

static void inspect_service(const char *service_name, const char *label) {
    SC_HANDLE manager = NULL;
    SC_HANDLE service = NULL;
    SERVICE_STATUS_PROCESS status;
    DWORD bytes_needed = 0;
    DWORD error;

    manager = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
    if (manager == NULL) {
        error = GetLastError();
        printf("SERVICE label=%s manager_open_error=%lu\n", label, (unsigned long)error);
        return;
    }

    service = OpenServiceA(manager, service_name, SERVICE_QUERY_STATUS);
    if (service == NULL) {
        error = GetLastError();
        printf("SERVICE label=%s name=%s open_error=%lu\n", label, service_name, (unsigned long)error);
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
        printf("SERVICE label=%s name=%s query_error=%lu\n", label, service_name, (unsigned long)error);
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

static void probe_clsid(const wchar_t *clsid_text, const char *clsid_ascii, const char *label) {
    CLSID clsid;
    HRESULT hr;
    IUnknown *instance = NULL;
    char clsid_key[128];
    char appid[128] = "";
    HKEY key = NULL;
    LONG reg_status;
    DWORD type = 0;
    DWORD size = (DWORD)sizeof(appid);

    printf("\n=== COM PROBE %s ===\n", label);

    hr = CLSIDFromString((LPOLESTR)clsid_text, &clsid);
    printf("CLSID_PARSE label=%s hr=0x%08lx\n", label, (unsigned long)hr);
    if (FAILED(hr)) return;

    if (snprintf(clsid_key, sizeof(clsid_key), "CLSID\\%s", clsid_ascii) < 0) {
        printf("CLSID_KEY label=%s path_format_error\n", label);
        return;
    }

    inspect_registry_key(clsid_key, label);

    reg_status = RegOpenKeyExA(HKEY_CLASSES_ROOT, clsid_key, 0, KEY_READ, &key);
    if (reg_status == ERROR_SUCCESS) {
        if (RegQueryValueExA(key, "AppID", NULL, &type, (BYTE *)appid, &size) == ERROR_SUCCESS &&
            (type == REG_SZ || type == REG_EXPAND_SZ)) {
            appid[sizeof(appid) - 1] = '\0';
            inspect_appid(appid, label);
            {
                char service_name[256];
                HKEY appid_key = NULL;
                DWORD service_size = (DWORD)sizeof(service_name);
                DWORD service_type = 0;
                LONG appid_status = RegOpenKeyExA(
                    HKEY_CLASSES_ROOT,
                    "AppID",
                    0,
                    KEY_READ,
                    &appid_key
                );
                (void)appid_status;
                if (appid_key != NULL) RegCloseKey(appid_key);

                if (snprintf(service_name, sizeof(service_name), "%s", "") >= 0) {
                    HKEY exact_appid_key = NULL;
                    char exact_path[256];
                    if (snprintf(exact_path, sizeof(exact_path), "AppID\\%s", appid) >= 0 &&
                        RegOpenKeyExA(HKEY_CLASSES_ROOT, exact_path, 0, KEY_READ, &exact_appid_key) == ERROR_SUCCESS) {
                        if (RegQueryValueExA(
                                exact_appid_key,
                                "LocalService",
                                NULL,
                                &service_type,
                                (BYTE *)service_name,
                                &service_size) == ERROR_SUCCESS &&
                            (service_type == REG_SZ || service_type == REG_EXPAND_SZ)) {
                            service_name[sizeof(service_name) - 1] = '\0';
                            inspect_service(service_name, label);
                        }
                        RegCloseKey(exact_appid_key);
                    }
                }
            }
        }
        RegCloseKey(key);
    } else {
        printf("CLSID_APPID_LOOKUP label=%s status=%ld\n", label, reg_status);
    }

    hr = CoCreateInstance(
        &clsid,
        NULL,
        CLSCTX_LOCAL_SERVER,
        &IID_IUnknown,
        (void **)&instance
    );
    printf("COCREATEINSTANCE label=%s context=LOCAL_SERVER hr=0x%08lx instance=%s\n",
           label,
           (unsigned long)hr,
           instance != NULL ? "present" : "null");
    if (instance != NULL) IUnknown_Release(instance);
}

int main(void) {
    HRESULT init_hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    printf("PROCESS_ARCH=x86\n");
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

#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <wchar.h>

#define COM_INPROC_SUCCESS "NEXAOS_COM_INPROC_REGISTRY_ACTIVATION_OK"
#define CLSID_TEXT L"{F2D74A63-4A12-4F76-8B1C-3F86A2E93110}"
#define CLSID_REGISTRY_PATH L"Software\\Classes\\CLSID\\" CLSID_TEXT
#ifdef _WIN64
#define INPROC_DLL_NAME L"com-inproc-server-probe-x64.dll"
#else
#define INPROC_DLL_NAME L"com-inproc-server-probe-x86.dll"
#endif

static const CLSID CLSID_NexaInprocProbe = {
    0xf2d74a63, 0x4a12, 0x4f76,
    {0x8b, 0x1c, 0x3f, 0x86, 0xa2, 0xe9, 0x31, 0x10}
};

static int fail_hresult(const char *operation, HRESULT result) {
    fprintf(stderr, "%s failed (HRESULT 0x%08lx)\n",
            operation, (unsigned long)result);
    return 0;
}

static int build_sibling_dll_path(WCHAR path[MAX_PATH]) {
    DWORD length = GetModuleFileNameW(NULL, path, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) {
        fprintf(stderr, "GetModuleFileNameW failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        return 0;
    }
    WCHAR *separator = wcsrchr(path, L'\\');
    if (separator == NULL) {
        fprintf(stderr, "Executable path did not contain a directory separator\n");
        return 0;
    }
    size_t directory_length = (size_t)(separator - path) + 1;
    size_t dll_length = wcslen(INPROC_DLL_NAME);
    if (directory_length + dll_length + 1 > MAX_PATH) {
        fprintf(stderr, "Sibling COM DLL path exceeds MAX_PATH\n");
        return 0;
    }
    memcpy(path + directory_length, INPROC_DLL_NAME,
           (dll_length + 1) * sizeof(WCHAR));
    return 1;
}

int main(void) {
    static const WCHAR threading_model[] = L"Both";
    WCHAR dll_path[MAX_PATH] = {0};
    HKEY class_key = NULL;
    HKEY server_key = NULL;
    IUnknown *first = NULL;
    IUnknown *second = NULL;
    BOOL com_initialized = FALSE;
    BOOL registration_created = FALSE;
    int ok = 0;
    LSTATUS status;

    HRESULT result = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (FAILED(result)) return fail_hresult("CoInitializeEx", result);
    com_initialized = TRUE;

    if (!build_sibling_dll_path(dll_path)) goto cleanup;
    DWORD attributes = GetFileAttributesW(dll_path);
    if (attributes == INVALID_FILE_ATTRIBUTES
        || (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        fprintf(stderr, "Expected sibling COM server DLL is missing\n");
        goto cleanup;
    }

    DWORD disposition = 0;
    status = RegCreateKeyExW(
        HKEY_CURRENT_USER, CLSID_REGISTRY_PATH, 0, NULL,
        REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, NULL,
        &class_key, &disposition
    );
    if (status != ERROR_SUCCESS) {
        fprintf(stderr, "RegCreateKeyExW(CLSID) failed (%ld)\n", (long)status);
        goto cleanup;
    }
    registration_created = TRUE;

    status = RegCreateKeyExW(
        class_key, L"InprocServer32", 0, NULL,
        REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, NULL,
        &server_key, &disposition
    );
    if (status != ERROR_SUCCESS) {
        fprintf(stderr, "RegCreateKeyExW(InprocServer32) failed (%ld)\n",
                (long)status);
        goto cleanup;
    }

    status = RegSetValueExW(
        server_key, NULL, 0, REG_SZ, (const BYTE *)dll_path,
        (DWORD)((wcslen(dll_path) + 1) * sizeof(WCHAR))
    );
    if (status == ERROR_SUCCESS) {
        status = RegSetValueExW(
            server_key, L"ThreadingModel", 0, REG_SZ,
            (const BYTE *)threading_model,
            (DWORD)sizeof(threading_model)
        );
    }
    if (status != ERROR_SUCCESS) {
        fprintf(stderr, "RegSetValueExW(COM registration) failed (%ld)\n",
                (long)status);
        goto cleanup;
    }

    result = CoCreateInstance(
        &CLSID_NexaInprocProbe,
        NULL,
        CLSCTX_INPROC_SERVER,
        &IID_IUnknown,
        (void **)&first
    );
    if (FAILED(result) || first == NULL) {
        fail_hresult("CoCreateInstance(HKCU InprocServer32)", result);
        goto cleanup;
    }

    result = first->lpVtbl->QueryInterface(
        first, &IID_IUnknown, (void **)&second
    );
    if (FAILED(result) || second == NULL) {
        fail_hresult("IUnknown::QueryInterface after registry activation", result);
        goto cleanup;
    }
    if (first != second) {
        fprintf(stderr, "COM IUnknown identity was not stable across QueryInterface\n");
        goto cleanup;
    }

    ok = 1;

cleanup:
    if (second != NULL) second->lpVtbl->Release(second);
    if (first != NULL) first->lpVtbl->Release(first);
    if (com_initialized) CoFreeUnusedLibraries();

    if (server_key != NULL) {
        RegCloseKey(server_key);
        server_key = NULL;
    }
    if (class_key != NULL) {
        LSTATUS delete_server = RegDeleteKeyW(class_key, L"InprocServer32");
        if (delete_server != ERROR_SUCCESS && delete_server != ERROR_FILE_NOT_FOUND) {
            fprintf(stderr, "RegDeleteKeyW(InprocServer32) failed (%ld)\n",
                    (long)delete_server);
            ok = 0;
        }
        RegCloseKey(class_key);
        class_key = NULL;
    }
    if (registration_created) {
        LSTATUS delete_class = RegDeleteKeyW(
            HKEY_CURRENT_USER, CLSID_REGISTRY_PATH
        );
        if (delete_class != ERROR_SUCCESS) {
            fprintf(stderr, "RegDeleteKeyW(CLSID) failed (%ld)\n",
                    (long)delete_class);
            ok = 0;
        }
    }
    if (com_initialized) CoUninitialize();

    if (ok) {
        puts(COM_INPROC_SUCCESS);
        fflush(stdout);
        return 0;
    }
    return 1;
}

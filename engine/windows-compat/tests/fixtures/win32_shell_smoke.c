#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <stdio.h>
#include <wchar.h>

#define SHELL_SUCCESS_MARKER "NEXAOS_WIN32_SHELL_COM_OK"

static int fail_hr(const char *operation, HRESULT result) {
    fprintf(stderr, "%s failed (HRESULT 0x%08lx)\n",
            operation, (unsigned long)result);
    return 1;
}

static int fail_win32(const char *operation) {
    fprintf(stderr, "%s failed (Win32 error %lu)\n",
            operation, (unsigned long)GetLastError());
    return 1;
}

static int is_directory(const WCHAR *path) {
    DWORD attributes = GetFileAttributesW(path);
    return attributes != INVALID_FILE_ATTRIBUTES
        && (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

static int test_known_folders(void) {
    WCHAR legacy_appdata[MAX_PATH] = {0};
    HRESULT result = SHGetFolderPathW(
        NULL, CSIDL_APPDATA | CSIDL_FLAG_CREATE, NULL,
        SHGFP_TYPE_CURRENT, legacy_appdata
    );
    if (FAILED(result)) {
        return fail_hr("SHGetFolderPathW(CSIDL_APPDATA)", result);
    }
    if (!is_directory(legacy_appdata)) {
        fprintf(stderr, "SHGetFolderPathW returned a missing directory\n");
        return 1;
    }

    PWSTR known_appdata = NULL;
    result = SHGetKnownFolderPath(
        &FOLDERID_RoamingAppData, KF_FLAG_CREATE, NULL, &known_appdata
    );
    if (FAILED(result)) {
        return fail_hr("SHGetKnownFolderPath(FOLDERID_RoamingAppData)", result);
    }
    int valid = known_appdata != NULL && is_directory(known_appdata);
    if (!valid) {
        fprintf(stderr, "SHGetKnownFolderPath returned a missing directory\n");
    }
    if (known_appdata != NULL) {
        CoTaskMemFree(known_appdata);
    }
    return valid ? 0 : 1;
}

static int test_shell_link_round_trip(void) {
    WCHAR executable[MAX_PATH] = {0};
    DWORD executable_length = GetModuleFileNameW(
        NULL, executable, (DWORD)(sizeof(executable) / sizeof(executable[0]))
    );
    if (executable_length == 0 || executable_length >= MAX_PATH) {
        return fail_win32("GetModuleFileNameW");
    }

    WCHAR temp_directory[MAX_PATH] = {0};
    DWORD temp_length = GetTempPathW(MAX_PATH, temp_directory);
    if (temp_length == 0 || temp_length >= MAX_PATH) {
        return fail_win32("GetTempPathW");
    }

    WCHAR link_path[MAX_PATH] = {0};
    if (GetTempFileNameW(temp_directory, L"nxa", 0, link_path) == 0) {
        return fail_win32("GetTempFileNameW");
    }
    if (!DeleteFileW(link_path)) {
        return fail_win32("DeleteFileW(temp placeholder)");
    }

    IShellLinkW *link = NULL;
    HRESULT result = CoCreateInstance(
        &CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER,
        &IID_IShellLinkW, (void **)&link
    );
    if (FAILED(result)) {
        return fail_hr("CoCreateInstance(CLSID_ShellLink)", result);
    }

    IPersistFile *persist = NULL;
    result = IShellLinkW_SetPath(link, executable);
    if (SUCCEEDED(result)) {
        result = IShellLinkW_SetDescription(
            link, L"NexaOS owned compatibility fixture"
        );
    }
    if (SUCCEEDED(result)) {
        result = IShellLinkW_QueryInterface(
            link, &IID_IPersistFile, (void **)&persist
        );
    }
    if (SUCCEEDED(result)) {
        result = IPersistFile_Save(persist, link_path, TRUE);
    }
    if (persist != NULL) {
        IPersistFile_Release(persist);
        persist = NULL;
    }
    IShellLinkW_Release(link);
    link = NULL;
    if (FAILED(result)) {
        DeleteFileW(link_path);
        return fail_hr("Create and save shell link", result);
    }

    IShellLinkW *loaded_link = NULL;
    result = CoCreateInstance(
        &CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER,
        &IID_IShellLinkW, (void **)&loaded_link
    );
    if (FAILED(result)) {
        DeleteFileW(link_path);
        return fail_hr("CoCreateInstance(reload CLSID_ShellLink)", result);
    }

    result = IShellLinkW_QueryInterface(
        loaded_link, &IID_IPersistFile, (void **)&persist
    );
    if (SUCCEEDED(result)) {
        result = IPersistFile_Load(persist, link_path, STGM_READ);
    }

    WCHAR resolved_path[MAX_PATH] = {0};
    if (SUCCEEDED(result)) {
        result = IShellLinkW_GetPath(
            loaded_link, resolved_path, MAX_PATH, NULL, SLGP_RAWPATH
        );
    }
    if (persist != NULL) {
        IPersistFile_Release(persist);
    }
    IShellLinkW_Release(loaded_link);
    BOOL removed = DeleteFileW(link_path);

    if (FAILED(result)) {
        return fail_hr("Load and resolve shell link", result);
    }
    if (!removed || lstrcmpiW(executable, resolved_path) != 0) {
        fprintf(stderr, "Shell link target round-trip did not match its source\n");
        return 1;
    }
    return 0;
}

int main(void) {
    HRESULT initialized = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (FAILED(initialized)) {
        return fail_hr("CoInitializeEx", initialized);
    }

    int result = test_known_folders();
    if (result == 0) {
        result = test_shell_link_round_trip();
    }
    CoUninitialize();

    if (result != 0) {
        return result;
    }
    puts(SHELL_SUCCESS_MARKER);
    fflush(stdout);
    return 0;
}

#define COBJMACROS
#define DIRECTINPUT_VERSION 0x0800
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dinput.h>
#include <xinput.h>
#include <wchar.h>
#include <stdio.h>

#define SUCCESS_MARKER "NEXAOS_GAME_INPUT_DISCOVERY_OK"
#define MAX_RAW_DEVICES 256U
#define MAX_DIRECTINPUT_DEVICES 256U
#define MAX_DEVICE_NAME_CHARS 4096U

typedef DWORD (WINAPI *XINPUT_GET_STATE)(DWORD, XINPUT_STATE *);
typedef DWORD (WINAPI *XINPUT_GET_CAPABILITIES)(DWORD, DWORD, XINPUT_CAPABILITIES *);

typedef struct input_counts {
    DWORD direct_input_devices;
    BOOL overflow;
} INPUT_COUNTS;

static BOOL CALLBACK count_directinput_device(
    const DIDEVICEINSTANCEW *device,
    void *context
) {
    INPUT_COUNTS *counts = (INPUT_COUNTS *)context;
    if (device == NULL || device->dwSize != sizeof(*device)
        || IsEqualGUID(&device->guidInstance, &GUID_NULL)) {
        counts->overflow = TRUE;
        return DIENUM_STOP;
    }
    if (counts->direct_input_devices >= MAX_DIRECTINPUT_DEVICES) {
        counts->overflow = TRUE;
        return DIENUM_STOP;
    }
    counts->direct_input_devices++;
    return DIENUM_CONTINUE;
}

static int test_directinput(void) {
    IDirectInput8W *input = NULL;
    INPUT_COUNTS counts = {0, FALSE};
    HRESULT hr;
    int result = 0;

    hr = DirectInput8Create(
        GetModuleHandleW(NULL),
        DIRECTINPUT_VERSION,
        &IID_IDirectInput8W,
        (void **)&input,
        NULL
    );
    if (FAILED(hr)) {
        fprintf(stderr, "DirectInput8Create failed (HRESULT 0x%08lx)\n",
                (unsigned long)hr);
        return 0;
    }

    hr = IDirectInput8_EnumDevices(
        input,
        DI8DEVCLASS_ALL,
        count_directinput_device,
        &counts,
        DIEDFL_ATTACHEDONLY
    );
    if (hr != DI_OK || counts.overflow) {
        fprintf(stderr,
                "IDirectInput8::EnumDevices failed or exceeded the bound (HRESULT 0x%08lx, count %lu)\n",
                (unsigned long)hr, (unsigned long)counts.direct_input_devices);
        goto cleanup;
    }

    printf("DirectInput8 enumerated %lu attached input devices\n",
           (unsigned long)counts.direct_input_devices);
    result = 1;

cleanup:
    if (input != NULL) IDirectInput8_Release(input);
    return result;
}

static int test_raw_input(void) {
    PRAWINPUTDEVICELIST devices = NULL;
    UINT count = 0;
    UINT actual;
    UINT index;
    int result = 0;

    actual = GetRawInputDeviceList(NULL, &count, sizeof(RAWINPUTDEVICELIST));
    if (actual == (UINT)-1) {
        fprintf(stderr, "GetRawInputDeviceList(size) failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        return 0;
    }
    /* Win32 specifies a zero return for the NULL-buffer size query;
       the device count is written through the count pointer. */
    if (actual != 0 || count > MAX_RAW_DEVICES) {
        fprintf(stderr,
                "GetRawInputDeviceList(size) violated the Win32 query contract or exceeded bounds (return %u, count %u)\n",
                actual, count);
        return 0;
    }
    if (count == 0) {
        puts("Raw Input reports no currently enumerated devices");
        return 1;
    }

    devices = (PRAWINPUTDEVICELIST)HeapAlloc(
        GetProcessHeap(), HEAP_ZERO_MEMORY,
        (SIZE_T)count * sizeof(RAWINPUTDEVICELIST)
    );
    if (devices == NULL) {
        fprintf(stderr, "HeapAlloc for RAWINPUTDEVICELIST failed\n");
        return 0;
    }

    actual = GetRawInputDeviceList(devices, &count, sizeof(RAWINPUTDEVICELIST));
    if (actual == (UINT)-1 || actual > MAX_RAW_DEVICES || actual != count) {
        fprintf(stderr, "GetRawInputDeviceList(data) failed or changed unexpectedly (error %lu, count %u, return %u)\n",
                (unsigned long)GetLastError(), count, actual);
        goto cleanup;
    }

    for (index = 0; index < actual; ++index) {
        RID_DEVICE_INFO info;
        UINT size = sizeof(info);
        UINT name_chars = 0;
        UINT allocated_name_chars;
        UINT name_result;
        WCHAR *name = NULL;

        ZeroMemory(&info, sizeof(info));
        info.cbSize = sizeof(info);
        name_result = GetRawInputDeviceInfoW(
            devices[index].hDevice, RIDI_DEVICEINFO, &info, &size
        );
        if (name_result == (UINT)-1 || size != sizeof(info)) {
            fprintf(stderr,
                    "GetRawInputDeviceInfoW(RIDI_DEVICEINFO) failed (Win32 error %lu)\n",
                    (unsigned long)GetLastError());
            goto cleanup;
        }
        if (info.dwType != RIM_TYPEMOUSE
            && info.dwType != RIM_TYPEKEYBOARD
            && info.dwType != RIM_TYPEHID) {
            fprintf(stderr, "Raw Input returned unknown device type %lu\n",
                    (unsigned long)info.dwType);
            goto cleanup;
        }

        name_result = GetRawInputDeviceInfoW(
            devices[index].hDevice, RIDI_DEVICENAME, NULL, &name_chars
        );
        if (name_result == (UINT)-1
            || name_chars == 0
            || name_chars > MAX_DEVICE_NAME_CHARS) {
            fprintf(stderr,
                    "GetRawInputDeviceInfoW(RIDI_DEVICENAME size) failed or exceeded bounds (error %lu, chars %u)\n",
                    (unsigned long)GetLastError(), name_chars);
            goto cleanup;
        }

        allocated_name_chars = name_chars;
        name = (WCHAR *)HeapAlloc(
            GetProcessHeap(), HEAP_ZERO_MEMORY,
            (SIZE_T)allocated_name_chars * sizeof(WCHAR)
        );
        if (name == NULL) {
            fprintf(stderr, "HeapAlloc for Raw Input device name failed\n");
            goto cleanup;
        }
        name_result = GetRawInputDeviceInfoW(
            devices[index].hDevice, RIDI_DEVICENAME, name, &name_chars
        );
        if (name_result == (UINT)-1
            || name_result == 0
            || name_result > allocated_name_chars
            || wmemchr(name, L'\0', allocated_name_chars) == NULL) {
            fprintf(stderr,
                    "GetRawInputDeviceInfoW(RIDI_DEVICENAME data) returned an invalid path (error %lu)\n",
                    (unsigned long)GetLastError());
            HeapFree(GetProcessHeap(), 0, name);
            goto cleanup;
        }
        HeapFree(GetProcessHeap(), 0, name);
    }

    printf("Raw Input queried %u present input device records and their names\n", actual);
    result = 1;

cleanup:
    if (devices != NULL) HeapFree(GetProcessHeap(), 0, devices);
    return result;
}

static int test_xinput(void) {
    static const WCHAR *dll_names[] = {
        L"xinput1_4.dll",
        L"xinput1_3.dll",
        L"xinput9_1_0.dll"
    };
    HMODULE module = NULL;
    XINPUT_GET_STATE get_state = NULL;
    XINPUT_GET_CAPABILITIES get_capabilities = NULL;
    unsigned int dll_index;
    DWORD controller;
    DWORD connected = 0;

    for (dll_index = 0; dll_index < sizeof(dll_names) / sizeof(dll_names[0]); ++dll_index) {
        module = LoadLibraryW(dll_names[dll_index]);
        if (module != NULL) break;
    }
    if (module == NULL) {
        fprintf(stderr, "No supported XInput runtime DLL could be loaded (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        return 0;
    }

    get_state = (XINPUT_GET_STATE)GetProcAddress(module, "XInputGetState");
    get_capabilities = (XINPUT_GET_CAPABILITIES)GetProcAddress(module, "XInputGetCapabilities");
    if (get_state == NULL || get_capabilities == NULL) {
        fprintf(stderr, "Loaded XInput runtime is missing required exports\n");
        FreeLibrary(module);
        return 0;
    }

    for (controller = 0; controller < XUSER_MAX_COUNT; ++controller) {
        XINPUT_STATE state;
        XINPUT_CAPABILITIES capabilities;
        DWORD state_result;
        DWORD capabilities_result;

        ZeroMemory(&state, sizeof(state));
        ZeroMemory(&capabilities, sizeof(capabilities));

        state_result = get_state(controller, &state);
        if (state_result != ERROR_SUCCESS
            && state_result != ERROR_DEVICE_NOT_CONNECTED) {
            fprintf(stderr,
                    "XInputGetState(%lu) returned unexpected status %lu\n",
                    (unsigned long)controller, (unsigned long)state_result);
            FreeLibrary(module);
            return 0;
        }

        capabilities_result = get_capabilities(
            controller, XINPUT_FLAG_GAMEPAD, &capabilities
        );
        if (capabilities_result != ERROR_SUCCESS
            && capabilities_result != ERROR_DEVICE_NOT_CONNECTED) {
            fprintf(stderr,
                    "XInputGetCapabilities(%lu) returned unexpected status %lu\n",
                    (unsigned long)controller, (unsigned long)capabilities_result);
            FreeLibrary(module);
            return 0;
        }

        if (state_result == ERROR_SUCCESS) {
            if (capabilities_result != ERROR_SUCCESS) {
                fprintf(stderr,
                        "XInput reports controller %lu connected but capabilities unavailable\n",
                        (unsigned long)controller);
                FreeLibrary(module);
                return 0;
            }
            connected++;
        }
    }

    printf("XInput queried all %u controller slots; %lu are connected\n",
           (unsigned int)XUSER_MAX_COUNT, (unsigned long)connected);
    FreeLibrary(module);
    return 1;
}

int main(void) {
    if (!test_directinput()) return 1;
    if (!test_raw_input()) return 1;
    if (!test_xinput()) return 1;
    puts(SUCCESS_MARKER);
    fflush(stdout);
    return 0;
}

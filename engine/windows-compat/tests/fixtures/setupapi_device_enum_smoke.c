#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setupapi.h>
#include <stdio.h>

#define SUCCESS_MARKER "NEXAOS_SETUPAPI_DEVICE_ENUMERATION_OK"
#define MAX_DEVICE_RECORDS 512U
#define MAX_PROPERTY_BYTES 4096U

#define MAX_INTERFACE_RECORDS 128U
#define MAX_INTERFACE_DETAIL_BYTES 8192U

static const GUID DEVICE_INTERFACE_CLASSES[] = {
    {0x4d1e55b2, 0xf16f, 0x11cf, {0x88, 0xcb, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30}},
    {0x53f56307, 0xb6bf, 0x11d0, {0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b}},
    {0x884b96c3, 0x56ef, 0x11d1, {0xbc, 0x8c, 0x00, 0xa0, 0xc9, 0x14, 0x05, 0xdd}},
    {0x378de44c, 0x56ef, 0x11d1, {0xbc, 0x8c, 0x00, 0xa0, 0xc9, 0x14, 0x05, 0xdd}}
};

static int enumerate_device_interface_class(const GUID *interface_class, DWORD *total) {
    HDEVINFO set;
    DWORD index;
    DWORD count = 0;
    int result = 0;

    set = SetupDiGetClassDevsW(
        interface_class, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE
    );
    if (set == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "SetupDiGetClassDevsW(DIGCF_DEVICEINTERFACE) failed (error %lu)\n",
                (unsigned long)GetLastError());
        return 0;
    }

    for (index = 0; index < MAX_INTERFACE_RECORDS; ++index) {
        SP_DEVICE_INTERFACE_DATA interface_data;
        DWORD required_bytes = 0;
        BYTE *detail_buffer = NULL;
        SP_DEVICE_INTERFACE_DETAIL_DATA_W *detail;
        DWORD path_capacity;
        DWORD char_index;
        BOOL terminated = FALSE;

        ZeroMemory(&interface_data, sizeof(interface_data));
        interface_data.cbSize = sizeof(interface_data);
        if (!SetupDiEnumDeviceInterfaces(
                set, NULL, interface_class, index, &interface_data)) {
            DWORD error = GetLastError();
            if (error == ERROR_NO_MORE_ITEMS) {
                result = 1;
                break;
            }
            fprintf(stderr,
                    "SetupDiEnumDeviceInterfaces(%lu) failed (error %lu)\n",
                    (unsigned long)index, (unsigned long)error);
            goto cleanup;
        }

        if (!SetupDiGetDeviceInterfaceDetailW(
                set, &interface_data, NULL, 0, &required_bytes, NULL)) {
            DWORD error = GetLastError();
            if (error != ERROR_INSUFFICIENT_BUFFER) {
                fprintf(stderr,
                        "SetupDiGetDeviceInterfaceDetailW(size) failed (error %lu)\n",
                        (unsigned long)error);
                goto cleanup;
            }
        }

        if (required_bytes < FIELD_OFFSET(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath)
                                + sizeof(WCHAR)
            || required_bytes > MAX_INTERFACE_DETAIL_BYTES) {
            fprintf(stderr,
                    "SetupAPI returned an invalid interface-detail size (%lu)\n",
                    (unsigned long)required_bytes);
            goto cleanup;
        }

        detail_buffer = (BYTE *)HeapAlloc(
            GetProcessHeap(), HEAP_ZERO_MEMORY, required_bytes
        );
        if (detail_buffer == NULL) {
            fprintf(stderr, "HeapAlloc for SetupAPI interface detail failed\n");
            goto cleanup;
        }

        detail = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)detail_buffer;
        detail->cbSize = sizeof(*detail);
        if (!SetupDiGetDeviceInterfaceDetailW(
                set, &interface_data, detail, required_bytes, NULL, NULL)) {
            fprintf(stderr,
                    "SetupDiGetDeviceInterfaceDetailW(data) failed (error %lu)\n",
                    (unsigned long)GetLastError());
            HeapFree(GetProcessHeap(), 0, detail_buffer);
            goto cleanup;
        }

        path_capacity = (required_bytes
            - FIELD_OFFSET(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath))
            / sizeof(WCHAR);
        for (char_index = 0; char_index < path_capacity; ++char_index) {
            if (detail->DevicePath[char_index] == L'\0') {
                terminated = TRUE;
                break;
            }
        }
        HeapFree(GetProcessHeap(), 0, detail_buffer);

        if (!terminated || char_index == 0) {
            fprintf(stderr, "SetupAPI returned an empty or unterminated device path\n");
            goto cleanup;
        }

        ++count;
    }

    if (index == MAX_INTERFACE_RECORDS) {
        fprintf(stderr,
                "SetupAPI interface enumeration reached the bounded record limit\n");
        goto cleanup;
    }

    *total += count;
    result = 1;

cleanup:
    if (!SetupDiDestroyDeviceInfoList(set)) {
        fprintf(stderr, "SetupDiDestroyDeviceInfoList(interface set) failed (error %lu)\n",
                (unsigned long)GetLastError());
        result = 0;
    }
    return result;
}

int main(void) {
    HDEVINFO devices;
    SP_DEVINFO_DATA info;
    DWORD index;
    DWORD enumerated = 0;
    DWORD with_description = 0;
    DWORD last_error = ERROR_SUCCESS;
    int result = 1;

    devices = SetupDiGetClassDevsW(
        NULL, NULL, NULL, DIGCF_ALLCLASSES | DIGCF_PRESENT
    );
    if (devices == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "SetupDiGetClassDevsW failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }

    for (index = 0; index < MAX_DEVICE_RECORDS; ++index) {
        BYTE property[MAX_PROPERTY_BYTES];
        DWORD property_type = 0;
        DWORD required_bytes = 0;

        ZeroMemory(&info, sizeof(info));
        info.cbSize = sizeof(info);

        if (!SetupDiEnumDeviceInfo(devices, index, &info)) {
            last_error = GetLastError();
            if (last_error == ERROR_NO_MORE_ITEMS) {
                result = 0;
                break;
            }
            fprintf(stderr,
                    "SetupDiEnumDeviceInfo(%lu) failed (Win32 error %lu)\n",
                    (unsigned long)index, (unsigned long)last_error);
            goto cleanup;
        }

        ++enumerated;
        if (enumerated > MAX_DEVICE_RECORDS) {
            fprintf(stderr, "SetupAPI device enumeration exceeded fixture bound\n");
            goto cleanup;
        }

        if (SetupDiGetDeviceRegistryPropertyW(
                devices, &info, SPDRP_DEVICEDESC, &property_type,
                NULL, 0, &required_bytes)) {
            /* A zero-length descriptor is unusual but not an inventory failure. */
            continue;
        }

        last_error = GetLastError();
        if (last_error != ERROR_INSUFFICIENT_BUFFER || required_bytes == 0
            || required_bytes > MAX_PROPERTY_BYTES) {
            /* Some present device nodes legitimately expose no description. */
            continue;
        }

        if (SetupDiGetDeviceRegistryPropertyW(
                devices, &info, SPDRP_DEVICEDESC, &property_type,
                property, sizeof(property), &required_bytes)) {
            if (property_type == REG_SZ && required_bytes >= sizeof(WCHAR)) {
                with_description++;
            }
        }
    }

    if (index == MAX_DEVICE_RECORDS) {
        fprintf(stderr,
                "SetupAPI enumeration reached the bounded record limit without end-of-list\n");
        goto cleanup;
    }

    {
        DWORD interface_total = 0;
        DWORD class_index;
        for (class_index = 0;
             class_index < sizeof(DEVICE_INTERFACE_CLASSES) / sizeof(DEVICE_INTERFACE_CLASSES[0]);
             ++class_index) {
            if (!enumerate_device_interface_class(
                    &DEVICE_INTERFACE_CLASSES[class_index], &interface_total)) {
                goto cleanup;
            }
        }
        printf("SetupAPI enumerated %lu present HID/disk/keyboard/mouse interfaces\n",
               (unsigned long)interface_total);
    }

    printf("SetupAPI enumerated %lu present device records; %lu exposed descriptions\n",
           (unsigned long)enumerated, (unsigned long)with_description);

cleanup:
    if (devices != INVALID_HANDLE_VALUE && devices != NULL) {
        if (!SetupDiDestroyDeviceInfoList(devices) && result == 0) {
            fprintf(stderr, "SetupDiDestroyDeviceInfoList failed (Win32 error %lu)\n",
                    (unsigned long)GetLastError());
            result = 1;
        }
    }
    if (result == 0) {
        puts(SUCCESS_MARKER);
        fflush(stdout);
    }
    return result;
}

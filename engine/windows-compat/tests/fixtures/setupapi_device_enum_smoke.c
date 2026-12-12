#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setupapi.h>
#include <stdio.h>

#define SUCCESS_MARKER "NEXAOS_SETUPAPI_DEVICE_ENUMERATION_OK"
#define MAX_DEVICE_RECORDS 512U
#define MAX_PROPERTY_BYTES 4096U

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

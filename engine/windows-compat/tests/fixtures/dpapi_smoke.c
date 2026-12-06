#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <string.h>

#define DPAPI_SUCCESS_MARKER "NEXAOS_DPAPI_ROUNDTRIP_OK"

int main(void) {
    static const BYTE payload[] =
        "NexaOS DPAPI compatibility fixture: protected user data";
    static const BYTE entropy_bytes[] =
        "NexaOS deterministic optional entropy";
    DATA_BLOB input = {(DWORD)(sizeof(payload) - 1), (BYTE *)payload};
    DATA_BLOB entropy = {
        (DWORD)(sizeof(entropy_bytes) - 1), (BYTE *)entropy_bytes
    };
    DATA_BLOB protected_blob = {0, NULL};
    DATA_BLOB recovered_blob = {0, NULL};
    LPWSTR description = NULL;
    int result = 1;

    if (!CryptProtectData(
            &input,
            L"NexaOS compatibility fixture",
            &entropy,
            NULL,
            NULL,
            CRYPTPROTECT_UI_FORBIDDEN,
            &protected_blob)) {
        fprintf(stderr, "CryptProtectData failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }
    if (protected_blob.pbData == NULL || protected_blob.cbData == 0
        || protected_blob.cbData > 1024 * 1024) {
        fprintf(stderr, "CryptProtectData returned an invalid output blob\n");
        goto cleanup;
    }
    if (protected_blob.cbData == input.cbData
        && memcmp(protected_blob.pbData, input.pbData, input.cbData) == 0) {
        fprintf(stderr, "CryptProtectData returned the plaintext unchanged\n");
        goto cleanup;
    }

    if (!CryptUnprotectData(
            &protected_blob,
            &description,
            &entropy,
            NULL,
            NULL,
            CRYPTPROTECT_UI_FORBIDDEN,
            &recovered_blob)) {
        fprintf(stderr, "CryptUnprotectData failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }
    if (description == NULL
        || lstrcmpW(description, L"NexaOS compatibility fixture") != 0) {
        fprintf(stderr, "DPAPI description did not survive protect/unprotect\n");
        goto cleanup;
    }
    if (recovered_blob.cbData != input.cbData
        || recovered_blob.pbData == NULL
        || memcmp(recovered_blob.pbData, input.pbData, input.cbData) != 0) {
        fprintf(stderr, "DPAPI recovered data did not match the original payload\n");
        goto cleanup;
    }

    result = 0;

cleanup:
    if (description != NULL) LocalFree(description);
    if (protected_blob.pbData != NULL) LocalFree(protected_blob.pbData);
    if (recovered_blob.pbData != NULL) LocalFree(recovered_blob.pbData);
    if (result == 0) {
        puts(DPAPI_SUCCESS_MARKER);
        fflush(stdout);
    }
    return result;
}

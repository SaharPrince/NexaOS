#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <string.h>

#define CRYPTOAPI_SUCCESS_MARKER "NEXAOS_CRYPTOAPI_SHA256_OK"

int main(void) {
    static const BYTE input[] = "abc";
    static const BYTE expected[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    HCRYPTPROV provider = 0;
    HCRYPTHASH hash = 0;
    BYTE digest[sizeof(expected)] = {0};
    DWORD digest_length = sizeof(digest);
    int result = 1;

    if (!CryptAcquireContextW(
            &provider, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        fprintf(stderr, "CryptAcquireContextW(PROV_RSA_AES) failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }
    if (!CryptCreateHash(provider, CALG_SHA_256, 0, 0, &hash)) {
        fprintf(stderr, "CryptCreateHash(CALG_SHA_256) failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }
    if (!CryptHashData(hash, input, (DWORD)(sizeof(input) - 1), 0)) {
        fprintf(stderr, "CryptHashData failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }
    if (!CryptGetHashParam(
            hash, HP_HASHVAL, digest, &digest_length, 0)) {
        fprintf(stderr, "CryptGetHashParam(HP_HASHVAL) failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }
    if (digest_length != sizeof(expected)
        || memcmp(digest, expected, sizeof(expected)) != 0) {
        fprintf(stderr, "CryptoAPI SHA-256 returned an incorrect digest\n");
        goto cleanup;
    }
    result = 0;

cleanup:
    if (hash != 0) CryptDestroyHash(hash);
    if (provider != 0) CryptReleaseContext(provider, 0);
    if (result == 0) {
        puts(CRYPTOAPI_SUCCESS_MARKER);
        fflush(stdout);
    }
    return result;
}

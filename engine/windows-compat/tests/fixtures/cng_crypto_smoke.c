#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <string.h>

#define SUCCESS_MARKER "NEXAOS_CNG_CRYPTO_OK"

static int fail_status(const char *operation, NTSTATUS status)
{
    fprintf(stderr, "%s failed (NTSTATUS 0x%08lx)\n",
            operation, (unsigned long)status);
    return 0;
}

static int test_hmac_sha256(void)
{
    static const UCHAR key_bytes[20] = {
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
        0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b
    };
    static const UCHAR message[] = "Hi There";
    static const UCHAR expected[32] = {
        0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53,
        0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b,
        0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7,
        0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7
    };

    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    PUCHAR object = NULL;
    UCHAR actual[sizeof(expected)] = {0};
    ULONG object_length = 0;
    ULONG returned = 0;
    NTSTATUS status;
    int success = 0;

    status = BCryptOpenAlgorithmProvider(
        &algorithm, BCRYPT_SHA256_ALGORITHM, NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG
    );
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptOpenAlgorithmProvider(HMAC-SHA256)", status);
        goto cleanup;
    }

    status = BCryptGetProperty(
        algorithm, BCRYPT_OBJECT_LENGTH, (PUCHAR)&object_length,
        (ULONG)sizeof(object_length), &returned, 0
    );
    if (!BCRYPT_SUCCESS(status) || returned != sizeof(object_length)
        || object_length == 0 || object_length > 1024 * 1024) {
        if (!BCRYPT_SUCCESS(status)) {
            fail_status("BCryptGetProperty(HMAC object length)", status);
        } else {
            fprintf(stderr, "HMAC object length result was invalid\n");
        }
        goto cleanup;
    }

    object = (PUCHAR)HeapAlloc(
        GetProcessHeap(), HEAP_ZERO_MEMORY, (SIZE_T)object_length
    );
    if (object == NULL) {
        fprintf(stderr, "Could not allocate the bounded HMAC object buffer\n");
        goto cleanup;
    }

    status = BCryptCreateHash(
        algorithm, &hash, object, object_length,
        (PUCHAR)key_bytes, (ULONG)sizeof(key_bytes), 0
    );
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptCreateHash(HMAC-SHA256)", status);
        goto cleanup;
    }

    status = BCryptHashData(hash, (PUCHAR)message,
                            (ULONG)(sizeof(message) - 1), 0);
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptHashData(HMAC-SHA256)", status);
        goto cleanup;
    }

    status = BCryptFinishHash(hash, actual, (ULONG)sizeof(actual), 0);
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptFinishHash(HMAC-SHA256)", status);
        goto cleanup;
    }

    if (memcmp(actual, expected, sizeof(expected)) != 0) {
        fprintf(stderr, "HMAC-SHA256 RFC 4231 known-answer mismatch\n");
        goto cleanup;
    }
    success = 1;

cleanup:
    if (hash != NULL) BCryptDestroyHash(hash);
    if (object != NULL) HeapFree(GetProcessHeap(), 0, object);
    if (algorithm != NULL) BCryptCloseAlgorithmProvider(algorithm, 0);
    return success;
}

static int test_pbkdf2_hmac_sha1(void)
{
    static const UCHAR password[] = "password";
    static const UCHAR salt[] = "salt";
    static const UCHAR expected[20] = {
        0x0c, 0x60, 0xc8, 0x0f, 0x96, 0x1f, 0x0e, 0x71,
        0xf3, 0xa9, 0xb5, 0x24, 0xaf, 0x60, 0x12, 0x06,
        0x2f, 0xe0, 0x37, 0xa6
    };

    BCRYPT_ALG_HANDLE algorithm = NULL;
    UCHAR derived[sizeof(expected)] = {0};
    NTSTATUS status;
    int success = 0;

    status = BCryptOpenAlgorithmProvider(
        &algorithm, BCRYPT_SHA1_ALGORITHM, NULL,
        BCRYPT_ALG_HANDLE_HMAC_FLAG
    );
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptOpenAlgorithmProvider(PBKDF2 HMAC-SHA1)", status);
        goto cleanup;
    }

    status = BCryptDeriveKeyPBKDF2(
        algorithm,
        (PUCHAR)password, (ULONG)(sizeof(password) - 1),
        (PUCHAR)salt, (ULONG)(sizeof(salt) - 1),
        1,
        derived, (ULONG)sizeof(derived),
        0
    );
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptDeriveKeyPBKDF2(RFC 6070)", status);
        goto cleanup;
    }

    if (memcmp(derived, expected, sizeof(expected)) != 0) {
        fprintf(stderr, "PBKDF2-HMAC-SHA1 RFC 6070 known-answer mismatch\n");
        goto cleanup;
    }
    success = 1;

cleanup:
    if (algorithm != NULL) BCryptCloseAlgorithmProvider(algorithm, 0);
    SecureZeroMemory(derived, sizeof(derived));
    return success;
}

static int test_aes_cbc_and_gcm(void)
{
    static const UCHAR key_bytes[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    static const UCHAR cbc_iv[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    static const UCHAR cbc_plaintext[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    static const UCHAR cbc_expected[16] = {
        0xc6, 0xa1, 0x3b, 0x37, 0x87, 0x8f, 0x5b, 0x82,
        0x6f, 0x4f, 0x81, 0x62, 0xa1, 0xc8, 0xd8, 0x79
    };
    static const UCHAR gcm_nonce[12] = {
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60,
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60
    };
    static const UCHAR gcm_auth_data[12] = {
        0x60, 0x50, 0x40, 0x30, 0x20, 0x10,
        0x60, 0x50, 0x40, 0x30, 0x20, 0x10
    };
    static const UCHAR gcm_plaintext[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
        0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10
    };
    static const UCHAR gcm_expected[32] = {
        0xe1, 0x82, 0xc3, 0xc0, 0x24, 0xfb, 0x86, 0x85,
        0xf3, 0xf1, 0x2b, 0x7d, 0x09, 0xb4, 0x73, 0x67,
        0x86, 0x64, 0xc3, 0xfe, 0xa3, 0x07, 0x61, 0xf8,
        0x16, 0xc9, 0x78, 0x7f, 0xe7, 0xb1, 0xc4, 0x94
    };
    static const UCHAR gcm_expected_tag[16] = {
        0x17, 0x9d, 0xc0, 0x7a, 0xf0, 0xcf, 0xaa, 0xd5,
        0x1c, 0x11, 0xc4, 0x4b, 0xd6, 0xa3, 0x3e, 0x77
    };

    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    PUCHAR key_object = NULL;
    ULONG object_length = 0;
    ULONG returned = 0;
    ULONG result_length = 0;
    ULONG gcm_mode_bytes = (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM);
    UCHAR iv[sizeof(cbc_iv)];
    UCHAR ciphertext[sizeof(gcm_plaintext)] = {0};
    UCHAR plaintext[sizeof(gcm_plaintext)] = {0};
    UCHAR tag[sizeof(gcm_expected_tag)] = {0};
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth_info;
    BCRYPT_AUTH_TAG_LENGTHS_STRUCT tag_lengths;
    NTSTATUS status;
    int success = 0;

    status = BCryptOpenAlgorithmProvider(
        &algorithm, BCRYPT_AES_ALGORITHM, NULL, 0
    );
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptOpenAlgorithmProvider(AES)", status);
        goto cleanup;
    }

    status = BCryptSetProperty(
        algorithm, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_CBC,
        (ULONG)sizeof(BCRYPT_CHAIN_MODE_CBC), 0
    );
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptSetProperty(AES-CBC)", status);
        goto cleanup;
    }

    status = BCryptGetProperty(
        algorithm, BCRYPT_OBJECT_LENGTH, (PUCHAR)&object_length,
        (ULONG)sizeof(object_length), &returned, 0
    );
    if (!BCRYPT_SUCCESS(status) || returned != sizeof(object_length)
        || object_length == 0 || object_length > 1024 * 1024) {
        if (!BCRYPT_SUCCESS(status)) {
            fail_status("BCryptGetProperty(AES object length)", status);
        } else {
            fprintf(stderr, "AES key object length result was invalid\n");
        }
        goto cleanup;
    }

    key_object = (PUCHAR)HeapAlloc(
        GetProcessHeap(), HEAP_ZERO_MEMORY, (SIZE_T)object_length
    );
    if (key_object == NULL) {
        fprintf(stderr, "Could not allocate the bounded AES key object buffer\n");
        goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(
        algorithm, &key, key_object, object_length,
        (PUCHAR)key_bytes, (ULONG)sizeof(key_bytes), 0
    );
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptGenerateSymmetricKey(AES-CBC)", status);
        goto cleanup;
    }

    memcpy(iv, cbc_iv, sizeof(iv));
    result_length = 0;
    status = BCryptEncrypt(
        key, (PUCHAR)cbc_plaintext, (ULONG)sizeof(cbc_plaintext),
        NULL, iv, (ULONG)sizeof(iv),
        ciphertext, (ULONG)sizeof(cbc_expected),
        &result_length, 0
    );
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptEncrypt(AES-CBC)", status);
        goto cleanup;
    }
    if (result_length != sizeof(cbc_expected)
        || memcmp(ciphertext, cbc_expected, sizeof(cbc_expected)) != 0) {
        fprintf(stderr, "AES-CBC known-answer encryption mismatch\n");
        goto cleanup;
    }

    memcpy(iv, cbc_iv, sizeof(iv));
    result_length = 0;
    status = BCryptDecrypt(
        key, ciphertext, (ULONG)sizeof(cbc_expected),
        NULL, iv, (ULONG)sizeof(iv),
        plaintext, (ULONG)sizeof(cbc_plaintext),
        &result_length, 0
    );
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptDecrypt(AES-CBC)", status);
        goto cleanup;
    }
    if (result_length != sizeof(cbc_plaintext)
        || memcmp(plaintext, cbc_plaintext, sizeof(cbc_plaintext)) != 0) {
        fprintf(stderr, "AES-CBC known-answer decryption mismatch\n");
        goto cleanup;
    }

    status = BCryptDestroyKey(key);
    key = NULL;
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptDestroyKey(AES-CBC)", status);
        goto cleanup;
    }

    status = BCryptSetProperty(
        algorithm, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        gcm_mode_bytes, 0
    );
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptSetProperty(AES-GCM)", status);
        goto cleanup;
    }

    returned = 0;
    ZeroMemory(&tag_lengths, sizeof(tag_lengths));
    status = BCryptGetProperty(
        algorithm, BCRYPT_AUTH_TAG_LENGTH, (PUCHAR)&tag_lengths,
        (ULONG)sizeof(tag_lengths), &returned, 0
    );
    if (!BCRYPT_SUCCESS(status) || returned != sizeof(tag_lengths)
        || tag_lengths.dwMinLength > sizeof(tag)
        || tag_lengths.dwMaxLength < sizeof(tag)
        || tag_lengths.dwIncrement == 0) {
        if (!BCRYPT_SUCCESS(status)) {
            fail_status("BCryptGetProperty(AES-GCM tag lengths)", status);
        } else {
            fprintf(stderr, "AES-GCM authentication tag length properties were invalid\n");
        }
        goto cleanup;
    }

    status = BCryptGenerateSymmetricKey(
        algorithm, &key, key_object, object_length,
        (PUCHAR)key_bytes, (ULONG)sizeof(key_bytes), 0
    );
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptGenerateSymmetricKey(AES-GCM)", status);
        goto cleanup;
    }

    ZeroMemory(&auth_info, sizeof(auth_info));
    auth_info.cbSize = sizeof(auth_info);
    auth_info.dwInfoVersion = 1;
    auth_info.pbNonce = (PUCHAR)gcm_nonce;
    auth_info.cbNonce = (ULONG)sizeof(gcm_nonce);
    auth_info.pbAuthData = (PUCHAR)gcm_auth_data;
    auth_info.cbAuthData = (ULONG)sizeof(gcm_auth_data);
    auth_info.pbTag = tag;
    auth_info.cbTag = (ULONG)sizeof(tag);

    result_length = 0;
    status = BCryptEncrypt(
        key, (PUCHAR)gcm_plaintext, (ULONG)sizeof(gcm_plaintext),
        &auth_info, NULL, 0,
        ciphertext, (ULONG)sizeof(ciphertext),
        &result_length, 0
    );
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptEncrypt(AES-GCM)", status);
        goto cleanup;
    }
    if (result_length != sizeof(gcm_expected)
        || memcmp(ciphertext, gcm_expected, sizeof(gcm_expected)) != 0
        || memcmp(tag, gcm_expected_tag, sizeof(gcm_expected_tag)) != 0) {
        fprintf(stderr, "AES-GCM authenticated encryption known-answer mismatch\n");
        goto cleanup;
    }

    ZeroMemory(plaintext, sizeof(plaintext));
    result_length = 0;
    status = BCryptDecrypt(
        key, ciphertext, (ULONG)sizeof(gcm_expected),
        &auth_info, NULL, 0,
        plaintext, (ULONG)sizeof(plaintext),
        &result_length, 0
    );
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptDecrypt(AES-GCM)", status);
        goto cleanup;
    }
    if (result_length != sizeof(gcm_plaintext)
        || memcmp(plaintext, gcm_plaintext, sizeof(gcm_plaintext)) != 0) {
        fprintf(stderr, "AES-GCM authenticated decryption known-answer mismatch\n");
        goto cleanup;
    }

    success = 1;

cleanup:
    if (key != NULL) BCryptDestroyKey(key);
    if (key_object != NULL) {
        SecureZeroMemory(key_object, object_length);
        HeapFree(GetProcessHeap(), 0, key_object);
    }
    if (algorithm != NULL) BCryptCloseAlgorithmProvider(algorithm, 0);
    SecureZeroMemory(plaintext, sizeof(plaintext));
    SecureZeroMemory(ciphertext, sizeof(ciphertext));
    SecureZeroMemory(tag, sizeof(tag));
    return success;
}

int main(void)
{
    if (!test_hmac_sha256()
        || !test_pbkdf2_hmac_sha1()
        || !test_aes_cbc_and_gcm()) {
        return 1;
    }

    puts(SUCCESS_MARKER);
    fflush(stdout);
    return 0;
}

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <string.h>

#define SUCCESS_MARKER "NEXAOS_CNG_WINE11_EXTENDED_CURVES_OK"
#define MAX_COORDINATE_BYTES 66u
#define MAX_PUBLIC_BLOB_BYTES (sizeof(BCRYPT_ECCKEY_BLOB) + 2u * MAX_COORDINATE_BYTES)
#define SHA256_BYTES 32u

static int status_ok(const char *operation, NTSTATUS status)
{
    if (BCRYPT_SUCCESS(status))
        return 1;
    fprintf(stderr, "%s failed (NTSTATUS 0x%08lx)\n",
            operation, (unsigned long)status);
    return 0;
}

static int hash_message(const WCHAR *algorithm_name, const UCHAR *message,
                        ULONG message_length, UCHAR *digest, ULONG digest_length)
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    PUCHAR object = NULL;
    ULONG object_length = 0, returned = 0;
    NTSTATUS status;
    int success = 0;

    status = BCryptOpenAlgorithmProvider(&algorithm, algorithm_name, NULL, 0);
    if (!status_ok("BCryptOpenAlgorithmProvider(hash)", status))
        goto cleanup;
    status = BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH,
                               (PUCHAR)&object_length, sizeof(object_length),
                               &returned, 0);
    if (!status_ok("BCryptGetProperty(hash object length)", status) ||
        returned != sizeof(object_length) || object_length == 0 ||
        object_length > 1024u * 1024u) {
        fprintf(stderr, "Hash object length was invalid\n");
        goto cleanup;
    }
    object = (PUCHAR)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, object_length);
    if (object == NULL) {
        fprintf(stderr, "Could not allocate bounded hash object buffer\n");
        goto cleanup;
    }
    status = BCryptCreateHash(algorithm, &hash, object, object_length, NULL, 0, 0);
    if (!status_ok("BCryptCreateHash", status))
        goto cleanup;
    status = BCryptHashData(hash, (PUCHAR)message, message_length, 0);
    if (!status_ok("BCryptHashData", status))
        goto cleanup;
    status = BCryptFinishHash(hash, digest, digest_length, 0);
    if (!status_ok("BCryptFinishHash", status))
        goto cleanup;
    success = 1;

cleanup:
    if (hash != NULL) BCryptDestroyHash(hash);
    if (object != NULL) {
        SecureZeroMemory(object, object_length);
        HeapFree(GetProcessHeap(), 0, object);
    }
    if (algorithm != NULL) BCryptCloseAlgorithmProvider(algorithm, 0);
    return success;
}

static int test_ecdsa_p521_sha512(void)
{
    static const UCHAR message[] =
        "NexaOS CNG P-521/SHA-512 public-key interoperability probe v1";
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE private_key = NULL, imported_public_key = NULL;
    BCRYPT_ECCKEY_BLOB header;
    UCHAR digest[64] = {0}, altered_digest[64] = {0};
    UCHAR signature[132] = {0}, public_blob[MAX_PUBLIC_BLOB_BYTES] = {0};
    ULONG signature_length = 0, public_blob_length = 0;
    const ULONG expected_blob_length =
        (ULONG)sizeof(BCRYPT_ECCKEY_BLOB) + 2u * 66u;
    NTSTATUS status;
    int success = 0;

    ZeroMemory(&header, sizeof(header));
    if (!hash_message(BCRYPT_SHA512_ALGORITHM, message,
                      (ULONG)(sizeof(message) - 1), digest, sizeof(digest)))
        goto cleanup;

    status = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_ECDSA_P521_ALGORITHM, NULL, 0);
    if (!status_ok("BCryptOpenAlgorithmProvider(ECDSA P-521)", status))
        goto cleanup;
    status = BCryptGenerateKeyPair(algorithm, &private_key, 521, 0);
    if (!status_ok("BCryptGenerateKeyPair(ECDSA P-521)", status))
        goto cleanup;
    status = BCryptFinalizeKeyPair(private_key, 0);
    if (!status_ok("BCryptFinalizeKeyPair(ECDSA P-521)", status))
        goto cleanup;

    status = BCryptSignHash(private_key, NULL, digest, sizeof(digest),
                            signature, sizeof(signature), &signature_length, 0);
    if (!status_ok("BCryptSignHash(ECDSA P-521/SHA-512)", status))
        goto cleanup;
    if (signature_length != 132u) {
        fprintf(stderr, "ECDSA P-521 signature length was not 132 bytes\n");
        goto cleanup;
    }

    status = BCryptExportKey(private_key, NULL, BCRYPT_ECCPUBLIC_BLOB,
                             NULL, 0, &public_blob_length, 0);
    if (!status_ok("BCryptExportKey(ECDSA P-521 size query)", status))
        goto cleanup;
    if (public_blob_length != expected_blob_length ||
        public_blob_length > sizeof(public_blob)) {
        fprintf(stderr, "ECDSA P-521 public blob length was invalid\n");
        goto cleanup;
    }
    status = BCryptExportKey(private_key, NULL, BCRYPT_ECCPUBLIC_BLOB,
                             public_blob, sizeof(public_blob), &public_blob_length, 0);
    if (!status_ok("BCryptExportKey(ECDSA P-521 public blob)", status))
        goto cleanup;
    if (public_blob_length != expected_blob_length) {
        fprintf(stderr, "ECDSA P-521 public blob output length changed\n");
        goto cleanup;
    }
    memcpy(&header, public_blob, sizeof(header));
    if (header.dwMagic != BCRYPT_ECDSA_PUBLIC_P521_MAGIC || header.cbKey != 66u) {
        fprintf(stderr, "ECDSA P-521 public blob header was invalid\n");
        goto cleanup;
    }

    status = BCryptImportKeyPair(algorithm, NULL, BCRYPT_ECCPUBLIC_BLOB,
                                 &imported_public_key, public_blob, public_blob_length, 0);
    if (!status_ok("BCryptImportKeyPair(ECDSA P-521 public blob)", status))
        goto cleanup;
    status = BCryptVerifySignature(imported_public_key, NULL, digest, sizeof(digest),
                                   signature, signature_length, 0);
    if (!status_ok("BCryptVerifySignature(imported ECDSA P-521 key)", status))
        goto cleanup;

    memcpy(altered_digest, digest, sizeof(altered_digest));
    altered_digest[0] ^= 0x80;
    status = BCryptVerifySignature(imported_public_key, NULL, altered_digest,
                                   sizeof(altered_digest), signature, signature_length, 0);
    if (BCRYPT_SUCCESS(status)) {
        fprintf(stderr, "ECDSA P-521 accepted a modified digest\n");
        goto cleanup;
    }

    puts("PASS: ECDSA P-521/SHA-512 sign, public export/import, verify, tamper rejection");
    success = 1;

cleanup:
    if (imported_public_key != NULL) BCryptDestroyKey(imported_public_key);
    if (private_key != NULL) BCryptDestroyKey(private_key);
    if (algorithm != NULL) BCryptCloseAlgorithmProvider(algorithm, 0);
    SecureZeroMemory(digest, sizeof(digest));
    SecureZeroMemory(altered_digest, sizeof(altered_digest));
    SecureZeroMemory(signature, sizeof(signature));
    SecureZeroMemory(public_blob, sizeof(public_blob));
    SecureZeroMemory(&header, sizeof(header));
    return success;
}

static int create_ecdh_pair(BCRYPT_ALG_HANDLE algorithm, ULONG key_bits,
                            ULONG coordinate_bytes, ULONG expected_magic,
                            BCRYPT_KEY_HANDLE *private_key, UCHAR *public_blob,
                            ULONG *public_blob_length, const char *curve)
{
    BCRYPT_ECCKEY_BLOB header;
    ULONG returned = 0;
    ULONG expected_length =
        (ULONG)sizeof(BCRYPT_ECCKEY_BLOB) + 2u * coordinate_bytes;
    NTSTATUS status;
    int success = 0;

    ZeroMemory(&header, sizeof(header));
    *private_key = NULL;
    *public_blob_length = 0;
    if (coordinate_bytes == 0 || coordinate_bytes > MAX_COORDINATE_BYTES ||
        expected_length > MAX_PUBLIC_BLOB_BYTES) {
        fprintf(stderr, "ECDH %s key dimensions exceeded the fixture bounds\n", curve);
        goto cleanup;
    }

    status = BCryptGenerateKeyPair(algorithm, private_key, key_bits, 0);
    if (!status_ok("BCryptGenerateKeyPair(ECDH)", status))
        goto cleanup;
    status = BCryptFinalizeKeyPair(*private_key, 0);
    if (!status_ok("BCryptFinalizeKeyPair(ECDH)", status))
        goto cleanup;

    status = BCryptExportKey(*private_key, NULL, BCRYPT_ECCPUBLIC_BLOB,
                             NULL, 0, public_blob_length, 0);
    if (!status_ok("BCryptExportKey(ECDH public size query)", status))
        goto cleanup;
    if (*public_blob_length != expected_length) {
        fprintf(stderr, "ECDH %s public blob size was invalid\n", curve);
        goto cleanup;
    }

    status = BCryptExportKey(*private_key, NULL, BCRYPT_ECCPUBLIC_BLOB,
                             public_blob, MAX_PUBLIC_BLOB_BYTES, &returned, 0);
    if (!status_ok("BCryptExportKey(ECDH public blob)", status))
        goto cleanup;
    if (returned != expected_length) {
        fprintf(stderr, "ECDH %s public blob output size changed\n", curve);
        goto cleanup;
    }
    *public_blob_length = returned;
    memcpy(&header, public_blob, sizeof(header));
    if (header.dwMagic != expected_magic || header.cbKey != coordinate_bytes) {
        fprintf(stderr, "ECDH %s public blob header was invalid\n", curve);
        goto cleanup;
    }
    success = 1;

cleanup:
    SecureZeroMemory(&header, sizeof(header));
    return success;
}

static int import_ecdh_public(BCRYPT_ALG_HANDLE algorithm, const UCHAR *blob,
                              ULONG blob_length, BCRYPT_KEY_HANDLE *public_key,
                              const char *curve)
{
    NTSTATUS status;
    *public_key = NULL;
    status = BCryptImportKeyPair(algorithm, NULL, BCRYPT_ECCPUBLIC_BLOB,
                                 public_key, (PUCHAR)blob, blob_length, 0);
    if (!status_ok("BCryptImportKeyPair(ECDH public blob)", status)) {
        fprintf(stderr, "ECDH %s public-key import failed\n", curve);
        return 0;
    }
    return 1;
}

static int derive_sha256_key(BCRYPT_SECRET_HANDLE secret,
                             UCHAR output[SHA256_BYTES], const char *curve)
{
    static const WCHAR hash_name[] = BCRYPT_SHA256_ALGORITHM;
    BCryptBuffer hash_parameter;
    BCryptBufferDesc parameters;
    ULONG derived_length = 0;
    NTSTATUS status;

    hash_parameter.cbBuffer = (ULONG)sizeof(hash_name);
    hash_parameter.BufferType = KDF_HASH_ALGORITHM;
    hash_parameter.pvBuffer = (PVOID)hash_name;
    parameters.ulVersion = BCRYPTBUFFER_VERSION;
    parameters.cBuffers = 1;
    parameters.pBuffers = &hash_parameter;

    status = BCryptDeriveKey(secret, BCRYPT_KDF_HASH, &parameters,
                             NULL, 0, &derived_length, 0);
    if (!status_ok("BCryptDeriveKey(SHA-256 KDF size query)", status))
        return 0;
    if (derived_length != SHA256_BYTES) {
        fprintf(stderr, "ECDH %s SHA-256 KDF returned an unexpected size\n", curve);
        return 0;
    }

    status = BCryptDeriveKey(secret, BCRYPT_KDF_HASH, &parameters,
                             output, SHA256_BYTES, &derived_length, 0);
    if (!status_ok("BCryptDeriveKey(SHA-256 KDF)", status))
        return 0;
    if (derived_length != SHA256_BYTES) {
        fprintf(stderr, "ECDH %s SHA-256 KDF output size changed\n", curve);
        return 0;
    }
    return 1;
}

static int test_ecdh_curve(const WCHAR *algorithm_name, const char *curve,
                           ULONG bits, ULONG coordinate_bytes, ULONG public_magic)
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE private_a = NULL, private_b = NULL, private_c = NULL;
    BCRYPT_KEY_HANDLE public_a_for_b = NULL, public_b_for_a = NULL, public_c_for_a = NULL;
    BCRYPT_SECRET_HANDLE secret_ab = NULL, secret_ba = NULL, secret_ac = NULL;
    UCHAR blob_a[MAX_PUBLIC_BLOB_BYTES] = {0};
    UCHAR blob_b[MAX_PUBLIC_BLOB_BYTES] = {0};
    UCHAR blob_c[MAX_PUBLIC_BLOB_BYTES] = {0};
    UCHAR key_ab[SHA256_BYTES] = {0}, key_ba[SHA256_BYTES] = {0};
    UCHAR key_ac[SHA256_BYTES] = {0};
    ULONG length_a = 0, length_b = 0, length_c = 0;
    NTSTATUS status;
    int success = 0;

    status = BCryptOpenAlgorithmProvider(&algorithm, algorithm_name, NULL, 0);
    if (!status_ok("BCryptOpenAlgorithmProvider(ECDH)", status))
        goto cleanup;

    if (!create_ecdh_pair(algorithm, bits, coordinate_bytes, public_magic,
                          &private_a, blob_a, &length_a, curve) ||
        !create_ecdh_pair(algorithm, bits, coordinate_bytes, public_magic,
                          &private_b, blob_b, &length_b, curve) ||
        !create_ecdh_pair(algorithm, bits, coordinate_bytes, public_magic,
                          &private_c, blob_c, &length_c, curve))
        goto cleanup;

    if (!import_ecdh_public(algorithm, blob_a, length_a, &public_a_for_b, curve) ||
        !import_ecdh_public(algorithm, blob_b, length_b, &public_b_for_a, curve) ||
        !import_ecdh_public(algorithm, blob_c, length_c, &public_c_for_a, curve))
        goto cleanup;

    status = BCryptSecretAgreement(private_a, public_b_for_a, &secret_ab, 0);
    if (!status_ok("BCryptSecretAgreement(A private, B public)", status))
        goto cleanup;
    status = BCryptSecretAgreement(private_b, public_a_for_b, &secret_ba, 0);
    if (!status_ok("BCryptSecretAgreement(B private, A public)", status))
        goto cleanup;
    status = BCryptSecretAgreement(private_a, public_c_for_a, &secret_ac, 0);
    if (!status_ok("BCryptSecretAgreement(A private, independent peer)", status))
        goto cleanup;

    if (!derive_sha256_key(secret_ab, key_ab, curve) ||
        !derive_sha256_key(secret_ba, key_ba, curve) ||
        !derive_sha256_key(secret_ac, key_ac, curve))
        goto cleanup;
    if (memcmp(key_ab, key_ba, sizeof(key_ab)) != 0) {
        fprintf(stderr, "ECDH %s peers derived different shared keys\n", curve);
        goto cleanup;
    }
    if (memcmp(key_ab, key_ac, sizeof(key_ab)) == 0) {
        fprintf(stderr, "ECDH %s independent peer produced the same derived key\n", curve);
        goto cleanup;
    }

    printf("PASS: ECDH %s reciprocal agreement, SHA-256 KDF equality, independent-peer separation\n",
           curve);
    success = 1;

cleanup:
    if (secret_ac != NULL) BCryptDestroySecret(secret_ac);
    if (secret_ba != NULL) BCryptDestroySecret(secret_ba);
    if (secret_ab != NULL) BCryptDestroySecret(secret_ab);
    if (public_c_for_a != NULL) BCryptDestroyKey(public_c_for_a);
    if (public_b_for_a != NULL) BCryptDestroyKey(public_b_for_a);
    if (public_a_for_b != NULL) BCryptDestroyKey(public_a_for_b);
    if (private_c != NULL) BCryptDestroyKey(private_c);
    if (private_b != NULL) BCryptDestroyKey(private_b);
    if (private_a != NULL) BCryptDestroyKey(private_a);
    if (algorithm != NULL) BCryptCloseAlgorithmProvider(algorithm, 0);
    SecureZeroMemory(blob_a, sizeof(blob_a));
    SecureZeroMemory(blob_b, sizeof(blob_b));
    SecureZeroMemory(blob_c, sizeof(blob_c));
    SecureZeroMemory(key_ab, sizeof(key_ab));
    SecureZeroMemory(key_ba, sizeof(key_ba));
    SecureZeroMemory(key_ac, sizeof(key_ac));
    return success;
}

int main(void)
{
    if (!test_ecdsa_p521_sha512())
        return 1;
    if (!test_ecdh_curve(BCRYPT_ECDH_P256_ALGORITHM, "P-256",
                         256, 32, BCRYPT_ECDH_PUBLIC_P256_MAGIC))
        return 1;
    if (!test_ecdh_curve(BCRYPT_ECDH_P384_ALGORITHM, "P-384",
                         384, 48, BCRYPT_ECDH_PUBLIC_P384_MAGIC))
        return 1;
    if (!test_ecdh_curve(BCRYPT_ECDH_P521_ALGORITHM, "P-521",
                         521, 66, BCRYPT_ECDH_PUBLIC_P521_MAGIC))
        return 1;

    puts(SUCCESS_MARKER);
    fflush(stdout);
    return 0;
}

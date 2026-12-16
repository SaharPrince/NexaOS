#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <string.h>

#define SUCCESS_MARKER "NEXAOS_CNG_ASYMMETRIC_SIGNATURE_OK"
#define MAX_RSA_BLOB_BYTES 4096u
#define MAX_SIGNATURE_BYTES 8192u

static int fail_status(const char *operation, NTSTATUS status)
{
    fprintf(stderr, "%s failed (NTSTATUS 0x%08lx)\n",
            operation, (unsigned long)status);
    return 0;
}

static int hash_message_with_algorithm(const WCHAR *algorithm_name,
                                      const UCHAR *message, ULONG message_length,
                                      UCHAR *digest, ULONG digest_length)
{
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    PUCHAR object = NULL;
    ULONG object_length = 0;
    ULONG returned = 0;
    NTSTATUS status;
    int success = 0;

    if (algorithm_name == NULL || digest == NULL ||
        digest_length == 0 || digest_length > 64) {
        fprintf(stderr, "Hash request exceeded the fixture bounds\n");
        goto cleanup;
    }

    status = BCryptOpenAlgorithmProvider(&algorithm, algorithm_name, NULL, 0);
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptOpenAlgorithmProvider(hash)", status);
        goto cleanup;
    }

    status = BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH,
                               (PUCHAR)&object_length, sizeof(object_length),
                               &returned, 0);
    if (!BCRYPT_SUCCESS(status) || returned != sizeof(object_length) ||
        object_length == 0 || object_length > 1024u * 1024u) {
        if (!BCRYPT_SUCCESS(status))
            fail_status("BCryptGetProperty(hash object length)", status);
        else
            fprintf(stderr, "Hash object length was invalid\n");
        goto cleanup;
    }

    object = (PUCHAR)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, object_length);
    if (object == NULL) {
        fprintf(stderr, "Could not allocate bounded hash object buffer\n");
        goto cleanup;
    }

    status = BCryptCreateHash(algorithm, &hash, object, object_length, NULL, 0, 0);
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptCreateHash", status);
        goto cleanup;
    }

    status = BCryptHashData(hash, (PUCHAR)message, message_length, 0);
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptHashData", status);
        goto cleanup;
    }

    status = BCryptFinishHash(hash, digest, digest_length, 0);
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptFinishHash", status);
        goto cleanup;
    }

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

static int hash_message_sha256(const UCHAR *message, ULONG message_length,
                               UCHAR digest[32])
{
    return hash_message_with_algorithm(BCRYPT_SHA256_ALGORITHM, message,
                                       message_length, digest, 32);
}


static int test_rsa_pss_sha256_sign_and_verify(
    BCRYPT_KEY_HANDLE private_key,
    BCRYPT_KEY_HANDLE imported_public_key,
    const UCHAR digest[32])
{
    BCRYPT_PSS_PADDING_INFO padding;
    UCHAR signature[512] = {0};
    UCHAR altered_digest[32] = {0};
    ULONG signature_length = 0;
    NTSTATUS status;
    int success = 0;

    padding.pszAlgId = BCRYPT_SHA256_ALGORITHM;
    padding.cbSalt = 32;

    status = BCryptSignHash(
        private_key, &padding,
        (PUCHAR)digest, 32,
        signature, (ULONG)sizeof(signature),
        &signature_length, BCRYPT_PAD_PSS
    );
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptSignHash(RSA-PSS SHA-256, 32-byte salt)", status);
        goto cleanup;
    }
    if (signature_length != 256) {
        fprintf(stderr, "RSA-PSS signature was not 256 bytes for the RSA-2048 key\n");
        goto cleanup;
    }

    status = BCryptVerifySignature(
        imported_public_key, &padding,
        (PUCHAR)digest, 32,
        signature, signature_length, BCRYPT_PAD_PSS
    );
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptVerifySignature(imported RSA-PSS public key)", status);
        goto cleanup;
    }

    memcpy(altered_digest, digest, sizeof(altered_digest));
    altered_digest[0] ^= 0x80;
    status = BCryptVerifySignature(
        imported_public_key, &padding,
        altered_digest, (ULONG)sizeof(altered_digest),
        signature, signature_length, BCRYPT_PAD_PSS
    );
    if (BCRYPT_SUCCESS(status)) {
        fprintf(stderr, "RSA-PSS verification accepted a modified digest\n");
        goto cleanup;
    }

    success = 1;

cleanup:
    SecureZeroMemory(signature, sizeof(signature));
    SecureZeroMemory(altered_digest, sizeof(altered_digest));
    return success;
}

static int test_rsa_sha256_sign_export_import_verify(void)
{
    static const UCHAR message[] =
        "NexaOS CNG asymmetric signing and public-key import compatibility probe v1";
    static const BCRYPT_PKCS1_PADDING_INFO padding = { BCRYPT_SHA256_ALGORITHM };

    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE private_key = NULL;
    BCRYPT_KEY_HANDLE imported_public_key = NULL;
    PUCHAR public_blob = NULL;
    PUCHAR signature = NULL;
    ULONG public_blob_length = 0;
    ULONG signature_length = 0;
    ULONG returned = 0;
    UCHAR digest[32] = {0};
    UCHAR altered_digest[32] = {0};
    NTSTATUS status;
    int success = 0;

    if (!hash_message_sha256(message, (ULONG)(sizeof(message) - 1), digest))
        goto cleanup;

    status = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_RSA_ALGORITHM, NULL, 0);
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptOpenAlgorithmProvider(RSA)", status);
        goto cleanup;
    }

    status = BCryptGenerateKeyPair(algorithm, &private_key, 2048, 0);
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptGenerateKeyPair(RSA-2048)", status);
        goto cleanup;
    }

    status = BCryptFinalizeKeyPair(private_key, 0);
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptFinalizeKeyPair(RSA-2048)", status);
        goto cleanup;
    }

    status = BCryptSignHash(private_key, (PVOID)&padding,
                            digest, (ULONG)sizeof(digest),
                            NULL, 0, &signature_length, BCRYPT_PAD_PKCS1);
    if (!BCRYPT_SUCCESS(status) || signature_length < 256 ||
        signature_length > MAX_SIGNATURE_BYTES) {
        if (!BCRYPT_SUCCESS(status))
            fail_status("BCryptSignHash(size query)", status);
        else
            fprintf(stderr, "RSA signature size was outside the fixture bounds\n");
        goto cleanup;
    }

    signature = (PUCHAR)HeapAlloc(
        GetProcessHeap(), HEAP_ZERO_MEMORY, signature_length
    );
    if (signature == NULL) {
        fprintf(stderr, "Could not allocate bounded RSA signature buffer\n");
        goto cleanup;
    }

    returned = 0;
    status = BCryptSignHash(private_key, (PVOID)&padding,
                            digest, (ULONG)sizeof(digest),
                            signature, signature_length, &returned,
                            BCRYPT_PAD_PKCS1);
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptSignHash(RSA PKCS#1 SHA-256)", status);
        goto cleanup;
    }
    if (returned != signature_length) {
        fprintf(stderr, "RSA signature output length changed unexpectedly\n");
        goto cleanup;
    }

    status = BCryptExportKey(private_key, NULL, BCRYPT_RSAPUBLIC_BLOB,
                             NULL, 0, &public_blob_length, 0);
    /* CNG's documented size-query form succeeds with a NULL output buffer
       and cbOutput == 0; accept success and validate the returned bound. */
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptExportKey(RSA public blob size query)", status);
        goto cleanup;
    }
    if (public_blob_length < sizeof(BCRYPT_RSAKEY_BLOB) ||
        public_blob_length > MAX_RSA_BLOB_BYTES) {
        fprintf(stderr, "RSA public blob size was outside the fixture bounds\n");
        goto cleanup;
    }

    public_blob = (PUCHAR)HeapAlloc(
        GetProcessHeap(), HEAP_ZERO_MEMORY, public_blob_length
    );
    if (public_blob == NULL) {
        fprintf(stderr, "Could not allocate bounded RSA public blob buffer\n");
        goto cleanup;
    }

    returned = 0;
    status = BCryptExportKey(private_key, NULL, BCRYPT_RSAPUBLIC_BLOB,
                             public_blob, public_blob_length, &returned, 0);
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptExportKey(RSA public blob)", status);
        goto cleanup;
    }
    if (returned != public_blob_length) {
        fprintf(stderr, "RSA public blob output length changed unexpectedly\n");
        goto cleanup;
    }

    status = BCryptImportKeyPair(algorithm, NULL, BCRYPT_RSAPUBLIC_BLOB,
                                 &imported_public_key, public_blob,
                                 public_blob_length, 0);
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptImportKeyPair(RSA public blob)", status);
        goto cleanup;
    }

    status = BCryptVerifySignature(imported_public_key, (PVOID)&padding,
                                   digest, (ULONG)sizeof(digest),
                                   signature, signature_length,
                                   BCRYPT_PAD_PKCS1);
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptVerifySignature(imported RSA public key)", status);
        goto cleanup;
    }

    memcpy(altered_digest, digest, sizeof(altered_digest));
    altered_digest[0] ^= 0x80;
    status = BCryptVerifySignature(imported_public_key, (PVOID)&padding,
                                   altered_digest, (ULONG)sizeof(altered_digest),
                                   signature, signature_length,
                                   BCRYPT_PAD_PKCS1);
    if (BCRYPT_SUCCESS(status)) {
        fprintf(stderr, "RSA signature verification accepted a modified digest\n");
        goto cleanup;
    }

    if (!test_rsa_pss_sha256_sign_and_verify(
            private_key, imported_public_key, digest))
        goto cleanup;
    success = 1;

cleanup:
    if (imported_public_key != NULL) BCryptDestroyKey(imported_public_key);
    if (private_key != NULL) BCryptDestroyKey(private_key);
    if (algorithm != NULL) BCryptCloseAlgorithmProvider(algorithm, 0);
    if (public_blob != NULL) {
        SecureZeroMemory(public_blob, public_blob_length);
        HeapFree(GetProcessHeap(), 0, public_blob);
    }
    if (signature != NULL) {
        SecureZeroMemory(signature, signature_length);
        HeapFree(GetProcessHeap(), 0, signature);
    }
    SecureZeroMemory(digest, sizeof(digest));
    SecureZeroMemory(altered_digest, sizeof(altered_digest));
    return success;
}


static int test_ecdsa_curve_sign_export_import_verify(
    const WCHAR *algorithm_name, const WCHAR *hash_algorithm,
    const char *curve_name, ULONG key_bits, ULONG coordinate_length,
    ULONG digest_length, ULONG expected_magic)
{
    static const UCHAR message[] =
        "NexaOS CNG ECDSA curve signing and public-key import probe v1";
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_KEY_HANDLE private_key = NULL;
    BCRYPT_KEY_HANDLE imported_public_key = NULL;
    UCHAR signature[132] = {0};
    UCHAR public_blob[sizeof(BCRYPT_ECCKEY_BLOB) + 132] = {0};
    UCHAR digest[64] = {0};
    UCHAR altered_digest[64] = {0};
    ULONG signature_length = 0;
    ULONG public_blob_length = 0;
    ULONG expected_public_blob_length = 0;
    BCRYPT_ECCKEY_BLOB ecc_header;
    NTSTATUS status;
    int success = 0;

    ZeroMemory(&ecc_header, sizeof(ecc_header));
    if (algorithm_name == NULL || hash_algorithm == NULL || curve_name == NULL ||
        coordinate_length == 0 || coordinate_length > 66 ||
        digest_length == 0 || digest_length > sizeof(digest) ||
        coordinate_length * 2 > sizeof(signature)) {
        fprintf(stderr, "ECDSA curve request exceeded the fixture bounds\n");
        goto cleanup;
    }
    expected_public_blob_length = (ULONG)sizeof(BCRYPT_ECCKEY_BLOB) +
        2 * coordinate_length;
    if (expected_public_blob_length > sizeof(public_blob)) {
        fprintf(stderr, "ECDSA %s public blob exceeded the fixture bounds\n", curve_name);
        goto cleanup;
    }

    if (!hash_message_with_algorithm(hash_algorithm, message,
            (ULONG)(sizeof(message) - 1), digest, digest_length))
        goto cleanup;

    status = BCryptOpenAlgorithmProvider(&algorithm, algorithm_name, NULL, 0);
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptOpenAlgorithmProvider(ECDSA)", status);
        goto cleanup;
    }

    status = BCryptGenerateKeyPair(algorithm, &private_key, key_bits, 0);
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptGenerateKeyPair(ECDSA)", status);
        goto cleanup;
    }

    status = BCryptFinalizeKeyPair(private_key, 0);
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptFinalizeKeyPair(ECDSA)", status);
        goto cleanup;
    }

    status = BCryptSignHash(private_key, NULL, digest, digest_length,
                            signature, (ULONG)sizeof(signature),
                            &signature_length, 0);
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptSignHash(ECDSA)", status);
        goto cleanup;
    }
    if (signature_length != coordinate_length * 2) {
        fprintf(stderr, "ECDSA %s signature length was invalid\n", curve_name);
        goto cleanup;
    }

    status = BCryptExportKey(private_key, NULL, BCRYPT_ECCPUBLIC_BLOB,
                             public_blob, (ULONG)sizeof(public_blob),
                             &public_blob_length, 0);
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptExportKey(ECDSA public blob)", status);
        goto cleanup;
    }
    if (public_blob_length != expected_public_blob_length) {
        fprintf(stderr, "ECDSA %s public blob length was invalid\n", curve_name);
        goto cleanup;
    }
    memcpy(&ecc_header, public_blob, sizeof(ecc_header));
    if (ecc_header.dwMagic != expected_magic ||
        ecc_header.cbKey != coordinate_length) {
        fprintf(stderr, "ECDSA %s public blob header was invalid\n", curve_name);
        goto cleanup;
    }

    status = BCryptImportKeyPair(algorithm, NULL, BCRYPT_ECCPUBLIC_BLOB,
                                 &imported_public_key, public_blob,
                                 public_blob_length, 0);
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptImportKeyPair(ECDSA public blob)", status);
        goto cleanup;
    }

    status = BCryptVerifySignature(imported_public_key, NULL, digest, digest_length,
                                   signature, signature_length, 0);
    if (!BCRYPT_SUCCESS(status)) {
        fail_status("BCryptVerifySignature(imported ECDSA public key)", status);
        goto cleanup;
    }

    memcpy(altered_digest, digest, digest_length);
    altered_digest[0] ^= 0x80;
    status = BCryptVerifySignature(imported_public_key, NULL,
                                   altered_digest, digest_length,
                                   signature, signature_length, 0);
    if (BCRYPT_SUCCESS(status)) {
        fprintf(stderr, "ECDSA %s verification accepted a modified digest\n", curve_name);
        goto cleanup;
    }

    success = 1;

cleanup:
    if (imported_public_key != NULL) BCryptDestroyKey(imported_public_key);
    if (private_key != NULL) BCryptDestroyKey(private_key);
    if (algorithm != NULL) BCryptCloseAlgorithmProvider(algorithm, 0);
    SecureZeroMemory(public_blob, sizeof(public_blob));
    SecureZeroMemory(signature, sizeof(signature));
    SecureZeroMemory(digest, sizeof(digest));
    SecureZeroMemory(altered_digest, sizeof(altered_digest));
    SecureZeroMemory(&ecc_header, sizeof(ecc_header));
    return success;
}

static int test_ecdsa_p256_sha256_sign_export_import_verify(void)
{
    return test_ecdsa_curve_sign_export_import_verify(
        BCRYPT_ECDSA_P256_ALGORITHM, BCRYPT_SHA256_ALGORITHM,
        "P-256", 256, 32, 32, BCRYPT_ECDSA_PUBLIC_P256_MAGIC);
}

static int test_ecdsa_p384_sha384_sign_export_import_verify(void)
{
    return test_ecdsa_curve_sign_export_import_verify(
        BCRYPT_ECDSA_P384_ALGORITHM, BCRYPT_SHA384_ALGORITHM,
        "P-384", 384, 48, 48, BCRYPT_ECDSA_PUBLIC_P384_MAGIC);
}


int main(void)
{
    if (!test_rsa_sha256_sign_export_import_verify())
        return 1;
    if (!test_ecdsa_p256_sha256_sign_export_import_verify())
        return 1;
    if (!test_ecdsa_p384_sha384_sign_export_import_verify())
        return 1;

    puts(SUCCESS_MARKER);
    fflush(stdout);
    return 0;
}

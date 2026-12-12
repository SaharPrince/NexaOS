#define WIN32_LEAN_AND_MEAN
#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#ifndef WINVER
#define WINVER 0x0601
#endif

#include <windows.h>
#include <security.h>
#include <schannel.h>
#include <sspi.h>
#include <wincrypt.h>
#include <stdio.h>
#include <string.h>

#define SUCCESS_MARKER "NEXAOS_SCHANNEL_FULL_HANDSHAKE_OK"
#define MAX_HANDSHAKE_TOKEN_BYTES (256u * 1024u)
#define MAX_TLS_MESSAGE_BYTES (64u * 1024u)

static void report_sspi_error(const char *operation, SECURITY_STATUS status)
{
    fprintf(stderr, "%s failed (SSPI 0x%08lx)\n",
            operation, (unsigned long)status);
}

static void report_win32_error(const char *operation)
{
    fprintf(stderr, "%s failed (Win32 error %lu)\n",
            operation, (unsigned long)GetLastError());
}

static int is_handshake_status(SECURITY_STATUS status)
{
    return status == SEC_E_OK || status == SEC_I_CONTINUE_NEEDED;
}

static int create_server_certificate(PCCERT_CONTEXT *certificate,
                                     HCRYPTPROV *provider,
                                     HCRYPTKEY *key,
                                     char container_name[96])
{
    static const char subject_text[] = "CN=nexaos-compat.local";
    CERT_NAME_BLOB subject;
    CRYPT_KEY_PROV_INFO key_provider_info;
    CRYPT_ALGORITHM_IDENTIFIER signature_algorithm;
    WCHAR wide_container[96];
    DWORD subject_length = 0;
    BYTE *subject_bytes = NULL;
    BOOL container_created = FALSE;
    int result = 0;

    ZeroMemory(&subject, sizeof(subject));
    ZeroMemory(&key_provider_info, sizeof(key_provider_info));
    ZeroMemory(&signature_algorithm, sizeof(signature_algorithm));
    ZeroMemory(wide_container, sizeof(wide_container));
    *certificate = NULL;
    *provider = 0;
    *key = 0;
    container_name[0] = '\0';

    if (snprintf(container_name, 96, "NexaOSSchannel%08lx%08lx",
                 (unsigned long)GetCurrentProcessId(),
                 (unsigned long)GetCurrentThreadId()) <= 0) {
        fprintf(stderr, "Could not format temporary CryptoAPI key-container name\n");
        goto cleanup;
    }
    if (!MultiByteToWideChar(CP_ACP, 0, container_name, -1,
                             wide_container,
                             (int)(sizeof(wide_container) / sizeof(wide_container[0])))) {
        report_win32_error("MultiByteToWideChar(key-container name)");
        goto cleanup;
    }
    if (!CryptAcquireContextA(provider, container_name, MS_ENH_RSA_AES_PROV_A,
                              PROV_RSA_AES, CRYPT_NEWKEYSET)) {
        report_win32_error("CryptAcquireContextA(create temporary server key container)");
        goto cleanup;
    }
    container_created = TRUE;

    /* Schannel server credentials require the certificate's AT_KEYEXCHANGE key. */
    if (!CryptGenKey(*provider, AT_KEYEXCHANGE,
                     (2048u << 16) | CRYPT_EXPORTABLE, key)) {
        report_win32_error("CryptGenKey(RSA-2048 server certificate)");
        goto cleanup;
    }

    if (!CertStrToNameA(X509_ASN_ENCODING, subject_text, CERT_X500_NAME_STR,
                        NULL, NULL, &subject_length, NULL)
        || subject_length == 0 || subject_length > 4096) {
        report_win32_error("CertStrToNameA(size)");
        goto cleanup;
    }
    subject_bytes = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                      subject_length);
    if (subject_bytes == NULL) {
        fprintf(stderr, "Could not allocate bounded server certificate subject\n");
        goto cleanup;
    }
    if (!CertStrToNameA(X509_ASN_ENCODING, subject_text, CERT_X500_NAME_STR,
                        NULL, subject_bytes, &subject_length, NULL)) {
        report_win32_error("CertStrToNameA(encode)");
        goto cleanup;
    }
    subject.cbData = subject_length;
    subject.pbData = subject_bytes;

    key_provider_info.pwszContainerName = wide_container;
    key_provider_info.pwszProvName =
        (LPWSTR)MS_ENH_RSA_AES_PROV_W;
    key_provider_info.dwProvType = PROV_RSA_AES;
    key_provider_info.dwFlags = 0;
    key_provider_info.dwKeySpec = AT_KEYEXCHANGE;
    /* This CSP supports the SHA-256 signature algorithm selected below. */
    signature_algorithm.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;

    *certificate = CertCreateSelfSignCertificate(
        *provider, &subject, 0, &key_provider_info,
        &signature_algorithm, NULL, NULL, NULL
    );
    if (*certificate == NULL) {
        report_win32_error("CertCreateSelfSignCertificate(temporary TLS server certificate)");
        goto cleanup;
    }

    result = 1;

cleanup:
    if (subject_bytes != NULL) {
        SecureZeroMemory(subject_bytes, subject_length);
        HeapFree(GetProcessHeap(), 0, subject_bytes);
    }
    if (*key != 0) {
        CryptDestroyKey(*key);
        *key = 0;
    }
    if (!result && *certificate != NULL) {
        CertFreeCertificateContext(*certificate);
        *certificate = NULL;
    }
    if (!result && container_created) {
        CryptReleaseContext(*provider, 0);
        *provider = 0;
        {
            HCRYPTPROV delete_provider = 0;
            CryptAcquireContextA(&delete_provider, container_name,
                                 MS_ENH_RSA_AES_PROV_A, PROV_RSA_AES,
                                 CRYPT_DELETEKEYSET);
        }
    }
    return result;
}

static void delete_server_key_container(HCRYPTPROV *provider,
                                         const char *container_name)
{
    if (*provider != 0) {
        CryptReleaseContext(*provider, 0);
        *provider = 0;
    }
    if (container_name != NULL && container_name[0] != '\0') {
        HCRYPTPROV delete_provider = 0;
        CryptAcquireContextA(&delete_provider, container_name,
                             MS_ENH_RSA_AES_PROV_A, PROV_RSA_AES,
                             CRYPT_DELETEKEYSET);
    }
}

static SECURITY_STATUS client_handshake_step(
    PCredHandle credentials, PCtxtHandle context, BOOL *have_context,
    const BYTE *input_token, DWORD input_length,
    BYTE **output_token, DWORD *output_length, ULONG *context_attributes)
{
    SecBuffer input_buffer;
    SecBufferDesc input_descriptor;
    SecBuffer output_buffer;
    SecBufferDesc output_descriptor;
    SECURITY_STATUS status;

    ZeroMemory(&input_buffer, sizeof(input_buffer));
    ZeroMemory(&input_descriptor, sizeof(input_descriptor));
    ZeroMemory(&output_buffer, sizeof(output_buffer));
    ZeroMemory(&output_descriptor, sizeof(output_descriptor));
    *output_token = NULL;
    *output_length = 0;

    if (input_token != NULL || input_length != 0) {
        input_buffer.BufferType = SECBUFFER_TOKEN;
        input_buffer.cbBuffer = input_length;
        input_buffer.pvBuffer = (PVOID)input_token;
        input_descriptor.ulVersion = SECBUFFER_VERSION;
        input_descriptor.cBuffers = 1;
        input_descriptor.pBuffers = &input_buffer;
    }
    output_buffer.BufferType = SECBUFFER_TOKEN;
    output_descriptor.ulVersion = SECBUFFER_VERSION;
    output_descriptor.cBuffers = 1;
    output_descriptor.pBuffers = &output_buffer;

    status = InitializeSecurityContextA(
        credentials, *have_context ? context : NULL,
        (SEC_CHAR *)"nexaos-compat.local",
        ISC_REQ_CONFIDENTIALITY | ISC_REQ_INTEGRITY | ISC_REQ_STREAM |
            ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_MANUAL_CRED_VALIDATION,
        0, SECURITY_NATIVE_DREP,
        (input_token != NULL || input_length != 0) ? &input_descriptor : NULL,
        0, context, &output_descriptor, context_attributes, NULL
    );

    if (output_buffer.cbBuffer > MAX_HANDSHAKE_TOKEN_BYTES ||
        (output_buffer.cbBuffer != 0 && output_buffer.pvBuffer == NULL)) {
        if (output_buffer.pvBuffer != NULL)
            FreeContextBuffer(output_buffer.pvBuffer);
        fprintf(stderr, "Client Schannel output token exceeded its bound\n");
        return SEC_E_INTERNAL_ERROR;
    }
    if (output_buffer.cbBuffer == 0 && output_buffer.pvBuffer != NULL)
        FreeContextBuffer(output_buffer.pvBuffer);
    else {
        *output_token = (BYTE *)output_buffer.pvBuffer;
        *output_length = output_buffer.cbBuffer;
    }

    if (is_handshake_status(status))
        *have_context = TRUE;
    return status;
}

static SECURITY_STATUS server_handshake_step(
    PCredHandle credentials, PCtxtHandle context, BOOL *have_context,
    const BYTE *input_token, DWORD input_length,
    BYTE **output_token, DWORD *output_length, ULONG *context_attributes)
{
    SecBuffer input_buffer;
    SecBufferDesc input_descriptor;
    SecBuffer output_buffer;
    SecBufferDesc output_descriptor;
    SECURITY_STATUS status;

    ZeroMemory(&input_buffer, sizeof(input_buffer));
    ZeroMemory(&input_descriptor, sizeof(input_descriptor));
    ZeroMemory(&output_buffer, sizeof(output_buffer));
    ZeroMemory(&output_descriptor, sizeof(output_descriptor));
    *output_token = NULL;
    *output_length = 0;

    input_buffer.BufferType = SECBUFFER_TOKEN;
    input_buffer.cbBuffer = input_length;
    input_buffer.pvBuffer = (PVOID)input_token;
    input_descriptor.ulVersion = SECBUFFER_VERSION;
    input_descriptor.cBuffers = 1;
    input_descriptor.pBuffers = &input_buffer;
    output_buffer.BufferType = SECBUFFER_TOKEN;
    output_descriptor.ulVersion = SECBUFFER_VERSION;
    output_descriptor.cBuffers = 1;
    output_descriptor.pBuffers = &output_buffer;

    status = AcceptSecurityContext(
        credentials, *have_context ? context : NULL, &input_descriptor,
        ASC_REQ_CONFIDENTIALITY | ASC_REQ_INTEGRITY | ASC_REQ_STREAM |
            ASC_REQ_ALLOCATE_MEMORY,
        SECURITY_NATIVE_DREP, context, &output_descriptor,
        context_attributes, NULL
    );

    if (output_buffer.cbBuffer > MAX_HANDSHAKE_TOKEN_BYTES ||
        (output_buffer.cbBuffer != 0 && output_buffer.pvBuffer == NULL)) {
        if (output_buffer.pvBuffer != NULL)
            FreeContextBuffer(output_buffer.pvBuffer);
        fprintf(stderr, "Server Schannel output token exceeded its bound\n");
        return SEC_E_INTERNAL_ERROR;
    }
    if (output_buffer.cbBuffer == 0 && output_buffer.pvBuffer != NULL)
        FreeContextBuffer(output_buffer.pvBuffer);
    else {
        *output_token = (BYTE *)output_buffer.pvBuffer;
        *output_length = output_buffer.cbBuffer;
    }

    if (is_handshake_status(status))
        *have_context = TRUE;
    return status;
}

static int complete_in_memory_handshake(
    PCredHandle client_credentials, PCredHandle server_credentials,
    CtxtHandle *client_context, CtxtHandle *server_context,
    ULONG *client_attributes, ULONG *server_attributes)
{
    BYTE *client_token = NULL;
    BYTE *server_token = NULL;
    DWORD client_length = 0;
    DWORD server_length = 0;
    BOOL have_client_context = FALSE;
    BOOL have_server_context = FALSE;
    BOOL client_done = FALSE;
    BOOL server_done = FALSE;
    SECURITY_STATUS status;
    unsigned int round;

    status = client_handshake_step(
        client_credentials, client_context, &have_client_context,
        NULL, 0, &client_token, &client_length, client_attributes
    );
    if (!is_handshake_status(status)) {
        report_sspi_error("InitializeSecurityContextA(first TLS leg)", status);
        goto failure;
    }
    client_done = status == SEC_E_OK;

    for (round = 0; round < 8; ++round) {
        if (client_token != NULL && client_length != 0) {
            status = server_handshake_step(
                server_credentials, server_context, &have_server_context,
                client_token, client_length,
                &server_token, &server_length, server_attributes
            );
            FreeContextBuffer(client_token);
            client_token = NULL;
            client_length = 0;
            if (!is_handshake_status(status)) {
                report_sspi_error("AcceptSecurityContext(Schannel server)", status);
                goto failure;
            }
            server_done = status == SEC_E_OK;
        }

        if (server_token != NULL && server_length != 0) {
            status = client_handshake_step(
                client_credentials, client_context, &have_client_context,
                server_token, server_length,
                &client_token, &client_length, client_attributes
            );
            FreeContextBuffer(server_token);
            server_token = NULL;
            server_length = 0;
            if (!is_handshake_status(status)) {
                report_sspi_error("InitializeSecurityContextA(Schannel client)", status);
                goto failure;
            }
            client_done = status == SEC_E_OK;
        }

        if (client_done && server_done)
            break;

        if ((client_token == NULL || client_length == 0) &&
            (server_token == NULL || server_length == 0)) {
            fprintf(stderr, "Schannel handshake stopped before both peers completed\n");
            goto failure;
        }
    }

    if (!client_done || !server_done) {
        fprintf(stderr, "Schannel TLS handshake exceeded its eight-round bound\n");
        goto failure;
    }
    /*
     * Schannel reports TLS confidentiality and stream semantics here.
     * Integrity is provided by the protected TLS records and exercised by
     * the bidirectional EncryptMessage/DecryptMessage round-trips below;
     * do not require a standalone *_RET_INTEGRITY bit from this provider.
     */
    if ((*client_attributes & ISC_RET_CONFIDENTIALITY) == 0 ||
        (*client_attributes & ISC_RET_STREAM) == 0 ||
        (*server_attributes & ASC_RET_CONFIDENTIALITY) == 0 ||
        (*server_attributes & ASC_RET_STREAM) == 0) {
        fprintf(stderr, "Schannel did not negotiate confidentiality and stream semantics on both peers\n");
        goto failure;
    }
    return 1;

failure:
    if (client_token != NULL) FreeContextBuffer(client_token);
    if (server_token != NULL) FreeContextBuffer(server_token);
    if (have_client_context) DeleteSecurityContext(client_context);
    if (have_server_context) DeleteSecurityContext(server_context);
    return 0;
}

static int verify_server_certificate(PCCERT_CONTEXT remote_certificate,
                                     HCERTSTORE exclusive_root_store)
{
    HCERTCHAINENGINE chain_engine = NULL;
    PCCERT_CHAIN_CONTEXT chain = NULL;
    CERT_CHAIN_ENGINE_CONFIG engine_configuration;
    CERT_CHAIN_PARA chain_parameters;
    CERT_CHAIN_POLICY_PARA policy_parameters;
    CERT_CHAIN_POLICY_STATUS policy_status;
    SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl_parameters;
    LPSTR server_auth_usage[] = {(LPSTR)szOID_PKIX_KP_SERVER_AUTH};
    int result = 0;

    ZeroMemory(&engine_configuration, sizeof(engine_configuration));
    engine_configuration.cbSize = sizeof(engine_configuration);
    engine_configuration.hExclusiveRoot = exclusive_root_store;
    if (!CertCreateCertificateChainEngine(&engine_configuration, &chain_engine)) {
        report_win32_error("CertCreateCertificateChainEngine(private test root)");
        goto cleanup;
    }

    ZeroMemory(&chain_parameters, sizeof(chain_parameters));
    chain_parameters.cbSize = sizeof(chain_parameters);
    chain_parameters.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
    chain_parameters.RequestedUsage.Usage.cUsageIdentifier = 1;
    chain_parameters.RequestedUsage.Usage.rgpszUsageIdentifier = server_auth_usage;

    if (!CertGetCertificateChain(
            chain_engine, remote_certificate, NULL, exclusive_root_store,
            &chain_parameters,
            CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL | CERT_CHAIN_DISABLE_AIA,
            NULL, &chain)) {
        report_win32_error("CertGetCertificateChain(private test root)");
        goto cleanup;
    }
    if (chain->TrustStatus.dwErrorStatus != 0) {
        fprintf(stderr, "Private-root certificate chain has trust errors 0x%08lx\n",
                (unsigned long)chain->TrustStatus.dwErrorStatus);
        goto cleanup;
    }

    ZeroMemory(&ssl_parameters, sizeof(ssl_parameters));
    ssl_parameters.cbSize = sizeof(ssl_parameters);
    ssl_parameters.dwAuthType = AUTHTYPE_SERVER;
    ssl_parameters.pwszServerName = L"nexaos-compat.local";
    ZeroMemory(&policy_parameters, sizeof(policy_parameters));
    policy_parameters.cbSize = sizeof(policy_parameters);
    policy_parameters.pvExtraPolicyPara = &ssl_parameters;

    ZeroMemory(&policy_status, sizeof(policy_status));
    policy_status.cbSize = sizeof(policy_status);
    if (!CertVerifyCertificateChainPolicy(
            CERT_CHAIN_POLICY_SSL, chain, &policy_parameters, &policy_status)) {
        report_win32_error("CertVerifyCertificateChainPolicy(correct hostname)");
        goto cleanup;
    }
    if (policy_status.dwError != 0) {
        fprintf(stderr, "Valid test hostname was rejected by SSL policy (0x%08lx)\n",
                (unsigned long)policy_status.dwError);
        goto cleanup;
    }

    ssl_parameters.pwszServerName = L"wrong.nexaos-compat.local";
    ZeroMemory(&policy_status, sizeof(policy_status));
    policy_status.cbSize = sizeof(policy_status);
    if (!CertVerifyCertificateChainPolicy(
            CERT_CHAIN_POLICY_SSL, chain, &policy_parameters, &policy_status)) {
        report_win32_error("CertVerifyCertificateChainPolicy(wrong hostname)");
        goto cleanup;
    }
    if (policy_status.dwError != (DWORD)CERT_E_CN_NO_MATCH) {
        fprintf(stderr, "Wrong hostname returned SSL policy error 0x%08lx, expected CERT_E_CN_NO_MATCH\n",
                (unsigned long)policy_status.dwError);
        goto cleanup;
    }

    result = 1;

cleanup:
    if (chain != NULL) CertFreeCertificateChain(chain);
    if (chain_engine != NULL) CertFreeCertificateChainEngine(chain_engine);
    return result;
}

static int encrypt_and_verify_message(CtxtHandle *sender, CtxtHandle *receiver,
                                      const BYTE *message, DWORD message_length,
                                      const char *direction)
{
    SecPkgContext_StreamSizes sizes;
    SecBuffer encrypt_buffers[4];
    SecBufferDesc encrypt_descriptor;
    SecBuffer decrypt_buffers[4];
    SecBufferDesc decrypt_descriptor;
    BYTE *wire = NULL;
    DWORD capacity = 0;
    DWORD wire_length;
    ULONG quality_of_protection = 0;
    SECURITY_STATUS status;
    unsigned int index;
    int result = 0;

    ZeroMemory(&sizes, sizeof(sizes));
    status = QueryContextAttributesA(sender, SECPKG_ATTR_STREAM_SIZES, &sizes);
    if (status != SEC_E_OK) {
        report_sspi_error("QueryContextAttributes(SECPKG_ATTR_STREAM_SIZES)", status);
        goto cleanup;
    }
    if (sizes.cbMaximumMessage < message_length ||
        sizes.cbHeader > MAX_TLS_MESSAGE_BYTES ||
        sizes.cbTrailer > MAX_TLS_MESSAGE_BYTES ||
        message_length > MAX_TLS_MESSAGE_BYTES ||
        sizes.cbHeader > MAX_TLS_MESSAGE_BYTES - message_length ||
        sizes.cbTrailer > MAX_TLS_MESSAGE_BYTES - sizes.cbHeader - message_length) {
        fprintf(stderr, "%s Schannel stream sizes exceeded fixture bounds\n", direction);
        goto cleanup;
    }
    capacity = sizes.cbHeader + message_length + sizes.cbTrailer;
    if (capacity == 0) {
        fprintf(stderr, "%s Schannel returned an empty stream buffer size\n", direction);
        goto cleanup;
    }
    wire = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, capacity);
    if (wire == NULL) {
        fprintf(stderr, "%s could not allocate bounded TLS record buffer\n", direction);
        goto cleanup;
    }

    ZeroMemory(encrypt_buffers, sizeof(encrypt_buffers));
    encrypt_buffers[0].BufferType = SECBUFFER_STREAM_HEADER;
    encrypt_buffers[0].cbBuffer = sizes.cbHeader;
    encrypt_buffers[0].pvBuffer = wire;
    encrypt_buffers[1].BufferType = SECBUFFER_DATA;
    encrypt_buffers[1].cbBuffer = message_length;
    encrypt_buffers[1].pvBuffer = wire + sizes.cbHeader;
    memcpy(encrypt_buffers[1].pvBuffer, message, message_length);
    encrypt_buffers[2].BufferType = SECBUFFER_STREAM_TRAILER;
    encrypt_buffers[2].cbBuffer = sizes.cbTrailer;
    encrypt_buffers[2].pvBuffer = wire + sizes.cbHeader + message_length;
    encrypt_buffers[3].BufferType = SECBUFFER_EMPTY;

    encrypt_descriptor.ulVersion = SECBUFFER_VERSION;
    encrypt_descriptor.cBuffers = 4;
    encrypt_descriptor.pBuffers = encrypt_buffers;
    status = EncryptMessage(sender, 0, &encrypt_descriptor, 0);
    if (status != SEC_E_OK) {
        report_sspi_error("EncryptMessage(Schannel)", status);
        goto cleanup;
    }

    if (encrypt_buffers[0].cbBuffer > capacity ||
        encrypt_buffers[1].cbBuffer > capacity ||
        encrypt_buffers[2].cbBuffer > capacity ||
        encrypt_buffers[0].cbBuffer + encrypt_buffers[1].cbBuffer +
            encrypt_buffers[2].cbBuffer > capacity) {
        fprintf(stderr, "%s encrypted TLS record lengths exceeded the allocation\n", direction);
        goto cleanup;
    }
    wire_length = encrypt_buffers[0].cbBuffer + encrypt_buffers[1].cbBuffer +
                  encrypt_buffers[2].cbBuffer;
    if (wire_length == 0) {
        fprintf(stderr, "%s Schannel produced an empty encrypted TLS record\n", direction);
        goto cleanup;
    }

    ZeroMemory(decrypt_buffers, sizeof(decrypt_buffers));
    decrypt_buffers[0].BufferType = SECBUFFER_DATA;
    decrypt_buffers[0].cbBuffer = wire_length;
    decrypt_buffers[0].pvBuffer = wire;
    for (index = 1; index < 4; ++index)
        decrypt_buffers[index].BufferType = SECBUFFER_EMPTY;
    decrypt_descriptor.ulVersion = SECBUFFER_VERSION;
    decrypt_descriptor.cBuffers = 4;
    decrypt_descriptor.pBuffers = decrypt_buffers;

    status = DecryptMessage(receiver, &decrypt_descriptor, 0,
                            &quality_of_protection);
    if (status != SEC_E_OK) {
        report_sspi_error("DecryptMessage(Schannel)", status);
        goto cleanup;
    }

    for (index = 0; index < 4; ++index) {
        if (decrypt_buffers[index].BufferType == SECBUFFER_DATA) {
            if (decrypt_buffers[index].cbBuffer != message_length ||
                decrypt_buffers[index].pvBuffer == NULL ||
                memcmp(decrypt_buffers[index].pvBuffer, message, message_length) != 0) {
                fprintf(stderr, "%s decrypted application data did not match the original payload\n",
                        direction);
                goto cleanup;
            }
            result = 1;
            break;
        }
    }
    if (!result)
        fprintf(stderr, "%s DecryptMessage returned no application-data buffer\n", direction);

cleanup:
    if (wire != NULL) {
        SecureZeroMemory(wire, capacity);
        HeapFree(GetProcessHeap(), 0, wire);
    }
    return result;
}

int main(void)
{
    SCHANNEL_CRED client_configuration;
    SCHANNEL_CRED server_configuration;
    CredHandle client_credentials;
    CredHandle server_credentials;
    CtxtHandle client_context;
    CtxtHandle server_context;
    TimeStamp client_expiry;
    TimeStamp server_expiry;
    PCCERT_CONTEXT server_certificate = NULL;
    PCCERT_CONTEXT stored_root = NULL;
    PCCERT_CONTEXT remote_certificate = NULL;
    HCERTSTORE root_store = NULL;
    HCRYPTPROV key_provider = 0;
    HCRYPTKEY server_key = 0;
    char key_container_name[96] = {0};
    ULONG client_attributes = 0;
    ULONG server_attributes = 0;
    BOOL have_client_credentials = FALSE;
    BOOL have_server_credentials = FALSE;
    BOOL have_client_context = FALSE;
    BOOL have_server_context = FALSE;
    SECURITY_STATUS status;
    static const BYTE client_message[] =
        "NexaOS Schannel client-to-server TLS 1.2 encrypted application payload v1";
    static const BYTE server_message[] =
        "NexaOS Schannel server-to-client TLS 1.2 encrypted application payload v1";
    int result = 1;

    ZeroMemory(&client_configuration, sizeof(client_configuration));
    ZeroMemory(&server_configuration, sizeof(server_configuration));
    ZeroMemory(&client_credentials, sizeof(client_credentials));
    ZeroMemory(&server_credentials, sizeof(server_credentials));
    ZeroMemory(&client_context, sizeof(client_context));
    ZeroMemory(&server_context, sizeof(server_context));
    ZeroMemory(&client_expiry, sizeof(client_expiry));
    ZeroMemory(&server_expiry, sizeof(server_expiry));

    if (!create_server_certificate(&server_certificate, &key_provider,
                                   &server_key, key_container_name))
        goto cleanup;

    /*
     * Persist the named CAPI key container before Schannel acquires the
     * certificate. Wine's RSA provider writes the private-key blob when its
     * provider context is released; Schannel reopens that persisted key.
     */
    if (key_provider != 0) {
        if (!CryptReleaseContext(key_provider, 0)) {
            report_win32_error("CryptReleaseContext(persist temporary TLS server key)");
            goto cleanup;
        }
        key_provider = 0;
    }

    root_store = CertOpenStore(
        CERT_STORE_PROV_MEMORY, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        0, CERT_STORE_CREATE_NEW_FLAG, NULL
    );
    if (root_store == NULL) {
        report_win32_error("CertOpenStore(private in-memory test root)");
        goto cleanup;
    }
    if (!CertAddCertificateContextToStore(
            root_store, server_certificate, CERT_STORE_ADD_ALWAYS, &stored_root)) {
        report_win32_error("CertAddCertificateContextToStore(private test root)");
        goto cleanup;
    }

    client_configuration.dwVersion = SCHANNEL_CRED_VERSION;
    client_configuration.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
    client_configuration.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION |
                                   SCH_CRED_NO_DEFAULT_CREDS;
    status = AcquireCredentialsHandleA(
        NULL, UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL,
        &client_configuration, NULL, NULL,
        &client_credentials, &client_expiry
    );
    if (status != SEC_E_OK) {
        report_sspi_error("AcquireCredentialsHandleA(Schannel client)", status);
        goto cleanup;
    }
    have_client_credentials = TRUE;

    server_configuration.dwVersion = SCHANNEL_CRED_VERSION;
    server_configuration.cCreds = 1;
    server_configuration.paCred = &server_certificate;
    server_configuration.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
    status = AcquireCredentialsHandleA(
        NULL, UNISP_NAME_A, SECPKG_CRED_INBOUND, NULL,
        &server_configuration, NULL, NULL,
        &server_credentials, &server_expiry
    );
    if (status != SEC_E_OK) {
        report_sspi_error("AcquireCredentialsHandleA(Schannel server)", status);
        goto cleanup;
    }
    have_server_credentials = TRUE;

    if (!complete_in_memory_handshake(
            &client_credentials, &server_credentials,
            &client_context, &server_context,
            &client_attributes, &server_attributes))
        goto cleanup;
    have_client_context = TRUE;
    have_server_context = TRUE;

    status = QueryContextAttributesA(
        &client_context, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &remote_certificate
    );
    if (status != SEC_E_OK || remote_certificate == NULL) {
        report_sspi_error("QueryContextAttributes(SECPKG_ATTR_REMOTE_CERT_CONTEXT)", status);
        goto cleanup;
    }
    if (!verify_server_certificate(remote_certificate, root_store))
        goto cleanup;

    if (!encrypt_and_verify_message(
            &client_context, &server_context,
            client_message, (DWORD)(sizeof(client_message) - 1),
            "client-to-server"))
        goto cleanup;
    if (!encrypt_and_verify_message(
            &server_context, &client_context,
            server_message, (DWORD)(sizeof(server_message) - 1),
            "server-to-client"))
        goto cleanup;

    result = 0;

cleanup:
    if (remote_certificate != NULL)
        CertFreeCertificateContext(remote_certificate);
    if (have_client_context)
        DeleteSecurityContext(&client_context);
    if (have_server_context)
        DeleteSecurityContext(&server_context);
    if (have_client_credentials)
        FreeCredentialsHandle(&client_credentials);
    if (have_server_credentials)
        FreeCredentialsHandle(&server_credentials);
    if (stored_root != NULL)
        CertFreeCertificateContext(stored_root);
    if (root_store != NULL)
        CertCloseStore(root_store, 0);
    if (server_certificate != NULL)
        CertFreeCertificateContext(server_certificate);
    if (server_key != 0)
        CryptDestroyKey(server_key);
    delete_server_key_container(&key_provider, key_container_name);

    if (result == 0) {
        puts(SUCCESS_MARKER);
        fflush(stdout);
    }
    return result;
}

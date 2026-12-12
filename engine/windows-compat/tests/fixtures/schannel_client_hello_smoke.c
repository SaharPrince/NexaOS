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
#include <stdio.h>
#include <string.h>

#define SCHANNEL_MARKER "NEXAOS_SCHANNEL_CLIENT_HELLO_OK"
#define MAX_CLIENT_HELLO_BYTES (64u * 1024u)

int main(void) {
    SCHANNEL_CRED configuration;
    CredHandle credentials;
    CtxtHandle context;
    TimeStamp expiry;
    SecBuffer output_buffer;
    SecBufferDesc output_descriptor;
    SECURITY_STATUS status;
    ULONG context_attributes = 0;
    BOOL have_credentials = FALSE;
    BOOL have_context = FALSE;
    BYTE *token = NULL;
    DWORD token_length;
    DWORD record_length;
    DWORD handshake_length;
    int result = 1;

    ZeroMemory(&configuration, sizeof(configuration));
    ZeroMemory(&credentials, sizeof(credentials));
    ZeroMemory(&context, sizeof(context));
    ZeroMemory(&expiry, sizeof(expiry));
    ZeroMemory(&output_buffer, sizeof(output_buffer));

    configuration.dwVersion = SCHANNEL_CRED_VERSION;
    configuration.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
    configuration.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION |
                            SCH_CRED_NO_DEFAULT_CREDS;

    status = AcquireCredentialsHandleA(
        NULL, UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL,
        &configuration, NULL, NULL, &credentials, &expiry
    );
    if (status != SEC_E_OK) {
        fprintf(stderr, "AcquireCredentialsHandleA(Schannel client) failed (SSPI 0x%08lx)\n",
                (unsigned long)status);
        goto cleanup;
    }
    have_credentials = TRUE;

    output_buffer.BufferType = SECBUFFER_TOKEN;
    output_buffer.cbBuffer = 0;
    output_buffer.pvBuffer = NULL;
    output_descriptor.ulVersion = SECBUFFER_VERSION;
    output_descriptor.cBuffers = 1;
    output_descriptor.pBuffers = &output_buffer;

    status = InitializeSecurityContextA(
        &credentials, NULL, (SEC_CHAR *)"nexaos-compat.local",
        ISC_REQ_CONFIDENTIALITY | ISC_REQ_STREAM |
            ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_MANUAL_CRED_VALIDATION,
        0, SECURITY_NATIVE_DREP, NULL, 0, &context,
        &output_descriptor, &context_attributes, NULL
    );
    if (status != SEC_I_CONTINUE_NEEDED && status != SEC_E_OK) {
        fprintf(stderr, "InitializeSecurityContextA(first TLS 1.2 leg) failed (SSPI 0x%08lx)\n",
                (unsigned long)status);
        goto cleanup;
    }
    have_context = TRUE;

    token = (BYTE *)output_buffer.pvBuffer;
    token_length = output_buffer.cbBuffer;
    if (token == NULL || token_length < 6 ||
        token_length > MAX_CLIENT_HELLO_BYTES) {
        fprintf(stderr, "Schannel returned an empty or out-of-bounds TLS token (%lu bytes)\n",
                (unsigned long)token_length);
        goto cleanup;
    }

    /* TLS record: handshake content type, TLS major version 3, and a
       ClientHello handshake message. This fixture does not claim a completed
       peer handshake; it verifies the first outbound SSPI leg only. */
    record_length = ((DWORD)token[3] << 8) | (DWORD)token[4];
    handshake_length = ((DWORD)token[6] << 16) |
                       ((DWORD)token[7] << 8) |
                       (DWORD)token[8];
    if (token[0] != 0x16 || token[1] != 0x03 ||
        record_length < 4 || record_length + 5 != token_length ||
        token[5] != 0x01 || handshake_length + 4 != record_length) {
        fprintf(stderr, "Schannel output is not one complete, bounded TLS ClientHello record\n");
        goto cleanup;
    }

    result = 0;

cleanup:
    if (token != NULL) FreeContextBuffer(token);
    if (have_context) DeleteSecurityContext(&context);
    if (have_credentials) FreeCredentialsHandle(&credentials);
    if (result == 0) {
        puts(SCHANNEL_MARKER);
        fflush(stdout);
    }
    return result;
}

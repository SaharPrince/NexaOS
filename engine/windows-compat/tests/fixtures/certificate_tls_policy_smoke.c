#define WIN32_LEAN_AND_MEAN
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601 /* Exclusive root stores are supported from Windows 7. */
#endif
#ifndef WINVER
#define WINVER 0x0601
#endif
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <string.h>

#define CERT_TLS_SUCCESS_MARKER "NEXAOS_CERTIFICATE_TLS_POLICY_OK"

/* Public-only, self-signed test root and server leaf. Neither private key is
   stored in the repository. The root is trusted only in an in-memory store. */
static const char root_certificate_base64[] =
    "MIIBjDCCATOgAwIBAgIITkVYQSAmEgEwCgYIKoZIzj0EAwIwKTEnMCUGA1UEAwwe"
    "TmV4YU9TIENvbXBhdGliaWxpdHkgVGVzdCBSb290MB4XDTI0MDEwMTAwMDAwMFoX"
    "DTM2MDEwMTAwMDAwMFowKTEnMCUGA1UEAwweTmV4YU9TIENvbXBhdGliaWxpdHkg"
    "VGVzdCBSb290MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAELf5bpGbBcXSry5ep"
    "X9mL+xCg8ww3WSz6XDVGBqdB308Pake+fcxBau4V0EkQzUOWGLXRgHuXazLSa8+d"
    "GTL6tKNFMEMwEgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAQYwHQYD"
    "VR0OBBYEFDFmXus+nmzonjxAmfx8V8dO/d0tMAoGCCqGSM49BAMCA0cAMEQCIBnM"
    "vDQW7wrxFzi0dod4jnl7/lVEZAytsXX5I4IhHl8DAiAYi1PfHyZaajZ3LB8vn4m1"
    "2/pkF4xv22F+rWWWIT3Faw==";

static const char leaf_certificate_base64[] =
    "MIIB0zCCAXqgAwIBAgIITkVYQSAmEgIwCgYIKoZIzj0EAwIwKTEnMCUGA1UEAwwe"
    "TmV4YU9TIENvbXBhdGliaWxpdHkgVGVzdCBSb290MB4XDTI0MDEwMTAwMDAwMFoX"
    "DTM2MDEwMTAwMDAwMFowHjEcMBoGA1UEAwwTbmV4YW9zLWNvbXBhdC5sb2NhbDBZ"
    "MBMGByqGSM49AgEGCCqGSM49AwEHA0IABOV3eyI1IuDM4ZlTkG1zHOUp7HEs42R4"
    "Bisq4ZwgRjibqlIwwTXRKuh0uNTYVTdkmwkv7edQlSmsTgQ+EWgrGdujgZYwgZMw"
    "DAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwHgYDVR0RBBcwFYITbmV4YW9z"
    "LWNvbXBhdC5sb2NhbDATBgNVHSUEDDAKBggrBgEFBQcDATAfBgNVHSMEGDAWgBQx"
    "Zl7rPp5s6J48QJn8fFfHTv3dLTAdBgNVHQ4EFgQU+IUU6YGM5hBGqXQdsTzRWHA4"
    "+9UwCgYIKoZIzj0EAwIDRwAwRAIgdYFezrD8zOMZHpiGkjCm85OY0Rc46uQhmzyJ"
    "ehXhSbsCIHBOvSCVEcxCMgB01dM+8M8h/bbWCtcrzZNSezKbdYeL";

static PCCERT_CONTEXT decode_certificate(const char *encoded) {
    DWORD der_size = 0;
    BYTE *der = NULL;
    PCCERT_CONTEXT certificate = NULL;

    if (!CryptStringToBinaryA(
            encoded, 0, CRYPT_STRING_BASE64, NULL, &der_size, NULL, NULL)
        || der_size == 0 || der_size > 4096) {
        fprintf(stderr, "CryptStringToBinaryA(size) failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        return NULL;
    }
    der = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, der_size);
    if (der == NULL) {
        fprintf(stderr, "HeapAlloc(certificate DER) failed\n");
        return NULL;
    }
    if (!CryptStringToBinaryA(
            encoded, 0, CRYPT_STRING_BASE64, der, &der_size, NULL, NULL)) {
        fprintf(stderr, "CryptStringToBinaryA(decode) failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        HeapFree(GetProcessHeap(), 0, der);
        return NULL;
    }
    certificate = CertCreateCertificateContext(
        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, der, der_size
    );
    if (certificate == NULL) {
        fprintf(stderr, "CertCreateCertificateContext failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
    }
    HeapFree(GetProcessHeap(), 0, der);
    return certificate;
}

int main(void) {
    PCCERT_CONTEXT root_certificate = NULL;
    PCCERT_CONTEXT stored_root = NULL;
    PCCERT_CONTEXT leaf_certificate = NULL;
    HCERTSTORE root_store = NULL;
    HCERTCHAINENGINE chain_engine = NULL;
    PCCERT_CHAIN_CONTEXT chain = NULL;
    CERT_CHAIN_ENGINE_CONFIG engine_config;
    CERT_CHAIN_PARA chain_parameters;
    CERT_CHAIN_POLICY_PARA policy_parameters;
    CERT_CHAIN_POLICY_STATUS policy_status;
    SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl_parameters;
    LPSTR server_auth_usage[] = {(LPSTR)szOID_PKIX_KP_SERVER_AUTH};
    WCHAR subject_name[128] = {0};
    int result = 1;

    root_certificate = decode_certificate(root_certificate_base64);
    if (root_certificate == NULL) goto cleanup;
    leaf_certificate = decode_certificate(leaf_certificate_base64);
    if (leaf_certificate == NULL) goto cleanup;

    if (CertVerifyTimeValidity(NULL, root_certificate->pCertInfo) != 0
        || CertVerifyTimeValidity(NULL, leaf_certificate->pCertInfo) != 0) {
        fprintf(stderr, "The test root or server certificate is not time-valid\n");
        goto cleanup;
    }

    root_store = CertOpenStore(
        CERT_STORE_PROV_MEMORY,
        X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        0,
        CERT_STORE_CREATE_NEW_FLAG,
        NULL
    );
    if (root_store == NULL) {
        fprintf(stderr, "CertOpenStore(memory root store) failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }
    if (!CertAddCertificateContextToStore(
            root_store, root_certificate, CERT_STORE_ADD_ALWAYS, &stored_root)) {
        fprintf(stderr, "CertAddCertificateContextToStore(root) failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }

    DWORD name_length = CertGetNameStringW(
        leaf_certificate,
        CERT_NAME_SIMPLE_DISPLAY_TYPE,
        0,
        NULL,
        subject_name,
        (DWORD)(sizeof(subject_name) / sizeof(subject_name[0]))
    );
    if (name_length <= 1
        || lstrcmpW(subject_name, L"nexaos-compat.local") != 0) {
        fprintf(stderr, "The server certificate subject did not match the fixture\n");
        goto cleanup;
    }

    ZeroMemory(&engine_config, sizeof(engine_config));
    engine_config.cbSize = sizeof(engine_config);
    /* Only the embedded fixture root is trusted for this test. */
    engine_config.hExclusiveRoot = root_store;
    if (!CertCreateCertificateChainEngine(&engine_config, &chain_engine)) {
        fprintf(stderr, "CertCreateCertificateChainEngine failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }

    ZeroMemory(&chain_parameters, sizeof(chain_parameters));
    chain_parameters.cbSize = sizeof(chain_parameters);
    chain_parameters.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
    chain_parameters.RequestedUsage.Usage.cUsageIdentifier = 1;
    chain_parameters.RequestedUsage.Usage.rgpszUsageIdentifier = server_auth_usage;

    if (!CertGetCertificateChain(
            chain_engine,
            leaf_certificate,
            NULL,
            root_store,
            &chain_parameters,
            CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL | CERT_CHAIN_DISABLE_AIA,
            NULL,
            &chain)) {
        fprintf(stderr, "CertGetCertificateChain(offline) failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }
    if (chain->TrustStatus.dwErrorStatus != 0) {
        fprintf(stderr, "CertGetCertificateChain returned trust error 0x%08lx\n",
                (unsigned long)chain->TrustStatus.dwErrorStatus);
        goto cleanup;
    }
    if (chain->cChain != 1 || chain->rgpChain[0]->cElement != 2
        || !CertCompareCertificate(
            X509_ASN_ENCODING,
            leaf_certificate->pCertInfo,
            chain->rgpChain[0]->rgpElement[0]->pCertContext->pCertInfo)
        || !CertCompareCertificate(
            X509_ASN_ENCODING,
            root_certificate->pCertInfo,
            chain->rgpChain[0]->rgpElement[1]->pCertContext->pCertInfo)) {
        fprintf(stderr, "Offline certificate chain did not contain the expected leaf and exclusive test root\n");
        goto cleanup;
    }

    ZeroMemory(&ssl_parameters, sizeof(ssl_parameters));
    ssl_parameters.cbSize = sizeof(ssl_parameters);
    ssl_parameters.dwAuthType = AUTHTYPE_SERVER;
    ssl_parameters.fdwChecks = 0;
    ssl_parameters.pwszServerName = L"nexaos-compat.local";

    ZeroMemory(&policy_parameters, sizeof(policy_parameters));
    policy_parameters.cbSize = sizeof(policy_parameters);
    policy_parameters.pvExtraPolicyPara = &ssl_parameters;

    ZeroMemory(&policy_status, sizeof(policy_status));
    policy_status.cbSize = sizeof(policy_status);
    if (!CertVerifyCertificateChainPolicy(
            CERT_CHAIN_POLICY_SSL, chain, &policy_parameters, &policy_status)) {
        fprintf(stderr, "CertVerifyCertificateChainPolicy(SSL match) failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }
    if (policy_status.dwError != 0) {
        fprintf(stderr, "Valid SSL hostname returned trust error 0x%08lx\n",
                (unsigned long)policy_status.dwError);
        goto cleanup;
    }

    /* A different hostname must be rejected by SSL certificate policy. */
    ssl_parameters.pwszServerName = L"wrong.nexaos-compat.local";
    ZeroMemory(&policy_status, sizeof(policy_status));
    policy_status.cbSize = sizeof(policy_status);
    if (!CertVerifyCertificateChainPolicy(
            CERT_CHAIN_POLICY_SSL, chain, &policy_parameters, &policy_status)) {
        fprintf(stderr, "CertVerifyCertificateChainPolicy(SSL mismatch) failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }
    if (policy_status.dwError != (DWORD)CERT_E_CN_NO_MATCH) {
        fprintf(stderr, "SSL certificate policy returned 0x%08lx for an incorrect server name; expected CERT_E_CN_NO_MATCH\n",
                (unsigned long)policy_status.dwError);
        goto cleanup;
    }

    result = 0;

cleanup:
    if (chain != NULL) CertFreeCertificateChain(chain);
    if (chain_engine != NULL) CertFreeCertificateChainEngine(chain_engine);
    if (stored_root != NULL) CertFreeCertificateContext(stored_root);
    if (leaf_certificate != NULL) CertFreeCertificateContext(leaf_certificate);
    if (root_certificate != NULL) CertFreeCertificateContext(root_certificate);
    if (root_store != NULL) CertCloseStore(root_store, 0);
    if (result == 0) {
        puts(CERT_TLS_SUCCESS_MARKER);
        fflush(stdout);
    }
    return result;
}

#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <objidl.h>
#include <oleauto.h>
#include <stdio.h>
#include <string.h>

#define AUTOMATION_SUCCESS "NEXAOS_COM_OLE_AUTOMATION_OK"

static int fail_hresult(const char *operation, HRESULT result) {
    fprintf(stderr, "%s failed (HRESULT 0x%08lx)\n", operation, (unsigned long)result);
    return 1;
}

int main(void) {
    HRESULT initialized = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (FAILED(initialized)) return fail_hresult("CoInitializeEx", initialized);

    VARIANT source, converted;
    VariantInit(&source);
    VariantInit(&converted);
    SAFEARRAY *values = NULL;
    IStream *stream = NULL;
    int exit_code = 1;
    HRESULT result;

    source.vt = VT_BSTR;
    source.bstrVal = SysAllocString(L"4096");
    if (source.bstrVal == NULL) {
        fprintf(stderr, "SysAllocString returned NULL\n");
        goto cleanup;
    }
    result = VariantChangeType(&converted, &source, 0, VT_I4);
    if (FAILED(result)) {
        fail_hresult("VariantChangeType(BSTR to I4)", result);
        goto cleanup;
    }
    if (converted.vt != VT_I4 || converted.lVal != 4096) {
        fprintf(stderr, "VariantChangeType returned an unexpected value\n");
        goto cleanup;
    }

    values = SafeArrayCreateVector(VT_I4, 0, 3);
    if (values == NULL) {
        fprintf(stderr, "SafeArrayCreateVector returned NULL\n");
        goto cleanup;
    }
    LONG index = 1, value = 2048, readback_value = 0;
    result = SafeArrayPutElement(values, &index, &value);
    if (FAILED(result)) {
        fail_hresult("SafeArrayPutElement", result);
        goto cleanup;
    }
    result = SafeArrayGetElement(values, &index, &readback_value);
    if (FAILED(result) || readback_value != value) {
        fail_hresult("SafeArrayGetElement/compare", result);
        goto cleanup;
    }

    result = CreateStreamOnHGlobal(NULL, TRUE, &stream);
    if (FAILED(result) || stream == NULL) {
        fail_hresult("CreateStreamOnHGlobal", result);
        goto cleanup;
    }
    const char payload[] = "NexaOS COM stream round-trip";
    ULONG written = 0;
    result = IStream_Write(stream, payload, (ULONG)sizeof(payload), &written);
    if (FAILED(result) || written != (ULONG)sizeof(payload)) {
        fail_hresult("IStream::Write", result);
        goto cleanup;
    }
    LARGE_INTEGER origin;
    origin.QuadPart = 0;
    result = IStream_Seek(stream, origin, STREAM_SEEK_SET, NULL);
    if (FAILED(result)) {
        fail_hresult("IStream::Seek", result);
        goto cleanup;
    }
    char readback[sizeof(payload)];
    ZeroMemory(readback, sizeof(readback));
    ULONG read = 0;
    result = IStream_Read(stream, readback, (ULONG)sizeof(readback), &read);
    if (FAILED(result) || read != (ULONG)sizeof(payload)
        || memcmp(payload, readback, sizeof(payload)) != 0) {
        fail_hresult("IStream::Read/compare", result);
        goto cleanup;
    }

    exit_code = 0;
cleanup:
    if (stream != NULL) IStream_Release(stream);
    if (values != NULL) SafeArrayDestroy(values);
    VariantClear(&converted);
    VariantClear(&source);
    CoUninitialize();
    if (exit_code == 0) {
        puts(AUTOMATION_SUCCESS);
        fflush(stdout);
    }
    return exit_code;
}

#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wbemcli.h>
#include <oleauto.h>
#include <objbase.h>
#include <stdio.h>

#define SUCCESS_MARKER "NEXAOS_WMI_READONLY_INVENTORY_OK"
#define WMI_NAMESPACE L"ROOT\\CIMV2"
#define WMI_TIMEOUT_MS 10000UL

static int fail_hr(const char *operation, HRESULT hr) {
    fprintf(stderr, "%s failed (HRESULT 0x%08lx)\n",
            operation, (unsigned long)hr);
    return 0;
}

static int read_string_property(IWbemClassObject *object, const WCHAR *name) {
    VARIANT value;
    HRESULT hr;
    VariantInit(&value);
    hr = IWbemClassObject_Get(object, name, 0, &value, NULL, NULL);
    if (FAILED(hr)) {
        VariantClear(&value);
        return fail_hr("IWbemClassObject::Get", hr);
    }
    if (V_VT(&value) != VT_BSTR || V_BSTR(&value) == NULL
        || SysStringLen(V_BSTR(&value)) == 0) {
        fprintf(stderr, "WMI property %ls was not a non-empty BSTR\n", name);
        VariantClear(&value);
        return 0;
    }
    VariantClear(&value);
    return 1;
}

static int query_one_record(
    IWbemServices *services,
    const WCHAR *query_text,
    const WCHAR *required_string_property
) {
    BSTR language = SysAllocString(L"WQL");
    BSTR query = SysAllocString(query_text);
    IEnumWbemClassObject *enumerator = NULL;
    IWbemClassObject *object = NULL;
    ULONG returned = 0;
    HRESULT hr;
    int ok = 0;

    if (language == NULL || query == NULL) {
        fprintf(stderr, "SysAllocString failed while preparing WMI query\n");
        goto cleanup;
    }

    hr = IWbemServices_ExecQuery(
        services, language, query,
        WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
        NULL, &enumerator
    );
    if (FAILED(hr)) {
        fail_hr("IWbemServices::ExecQuery", hr);
        goto cleanup;
    }

    hr = IEnumWbemClassObject_Next(
        enumerator, WMI_TIMEOUT_MS, 1, &object, &returned
    );
    if (FAILED(hr) || returned != 1 || object == NULL) {
        fprintf(stderr,
                "WMI query returned no record (HRESULT 0x%08lx, count %lu)\n",
                (unsigned long)hr, (unsigned long)returned);
        goto cleanup;
    }

    if (!read_string_property(object, required_string_property)) {
        goto cleanup;
    }
    ok = 1;

cleanup:
    if (object != NULL) IWbemClassObject_Release(object);
    if (enumerator != NULL) IEnumWbemClassObject_Release(enumerator);
    if (query != NULL) SysFreeString(query);
    if (language != NULL) SysFreeString(language);
    return ok;
}

int main(void) {
    IWbemLocator *locator = NULL;
    IWbemServices *services = NULL;
    BSTR name_space = NULL;
    HRESULT hr;
    HRESULT security_hr;
    HRESULT init_hr;
    int result = 1;

    init_hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (FAILED(init_hr) && init_hr != RPC_E_CHANGED_MODE) {
        return fail_hr("CoInitializeEx", init_hr);
    }

    security_hr = CoInitializeSecurity(
        NULL, -1, NULL, NULL,
        RPC_C_AUTHN_LEVEL_DEFAULT,
        RPC_C_IMP_LEVEL_IMPERSONATE,
        NULL, EOAC_NONE, NULL
    );
    if (FAILED(security_hr) && security_hr != RPC_E_TOO_LATE) {
        fail_hr("CoInitializeSecurity", security_hr);
        goto cleanup;
    }

    hr = CoCreateInstance(
        &CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER,
        &IID_IWbemLocator, (void **)&locator
    );
    if (FAILED(hr)) {
        fail_hr("CoCreateInstance(CLSID_WbemLocator)", hr);
        goto cleanup;
    }

    name_space = SysAllocString(WMI_NAMESPACE);
    if (name_space == NULL) {
        fprintf(stderr, "Unable to allocate WMI namespace string\n");
        goto cleanup;
    }

    hr = IWbemLocator_ConnectServer(
        locator, name_space, NULL, NULL, NULL, 0, NULL, NULL, &services
    );
    if (FAILED(hr)) {
        fail_hr("IWbemLocator::ConnectServer(ROOT\\CIMV2)", hr);
        goto cleanup;
    }

    hr = CoSetProxyBlanket(
        (IUnknown *)services,
        RPC_C_AUTHN_WINNT,
        RPC_C_AUTHZ_NONE,
        NULL,
        RPC_C_AUTHN_LEVEL_CALL,
        RPC_C_IMP_LEVEL_IMPERSONATE,
        NULL,
        EOAC_NONE
    );
    if (FAILED(hr)) {
        fail_hr("CoSetProxyBlanket(WMI services)", hr);
        goto cleanup;
    }

    if (!query_one_record(
            services,
            L"SELECT Caption, Version FROM Win32_OperatingSystem",
            L"Caption")) {
        goto cleanup;
    }

    if (!query_one_record(
            services,
            L"SELECT Name, ProcessId FROM Win32_Process",
            L"Name")) {
        goto cleanup;
    }

    if (!query_one_record(
            services,
            L"SELECT Name, State FROM Win32_Service",
            L"Name")) {
        goto cleanup;
    }

    if (!query_one_record(
            services,
            L"SELECT Name, NumberOfLogicalProcessors FROM Win32_Processor",
            L"Name")) {
        goto cleanup;
    }

    if (!query_one_record(
            services,
            L"SELECT Name, NumberOfLogicalProcessors FROM Win32_ComputerSystem",
            L"Name")) {
        goto cleanup;
    }

    result = 0;

cleanup:
    if (services != NULL) IWbemServices_Release(services);
    if (locator != NULL) IWbemLocator_Release(locator);
    if (name_space != NULL) SysFreeString(name_space);
    if (SUCCEEDED(init_hr)) CoUninitialize();
    if (result == 0) {
        puts(SUCCESS_MARKER);
        fflush(stdout);
    }
    return result;
}

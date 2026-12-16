#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <stdio.h>

#define COM_ACTIVATION_SUCCESS "NEXAOS_COM_CLASS_ACTIVATION_OK"

static const GUID CLSID_NexaCompatProbe = {
    0x6a78a2d1, 0xa6a7, 0x4e21,
    {0x9a, 0x42, 0x70, 0x7d, 0x17, 0x31, 0x2c, 0x81}
};
static const GUID IID_NexaCompatProbe = {
    0xc3b9e711, 0x4d2f, 0x4dc8,
    {0xb0, 0x35, 0xc7, 0xa1, 0x4e, 0x9d, 0x55, 0x02}
};

typedef struct NexaCompatProbe NexaCompatProbe;

typedef struct NexaCompatProbeVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(
        NexaCompatProbe *self, REFIID iid, void **object
    );
    ULONG (STDMETHODCALLTYPE *AddRef)(NexaCompatProbe *self);
    ULONG (STDMETHODCALLTYPE *Release)(NexaCompatProbe *self);
    HRESULT (STDMETHODCALLTYPE *TransformValue)(
        NexaCompatProbe *self, LONG input, LONG *output
    );
} NexaCompatProbeVtbl;

struct NexaCompatProbe {
    const NexaCompatProbeVtbl *lpVtbl;
};

typedef struct ProbeObject {
    NexaCompatProbe iface;
    volatile LONG references;
} ProbeObject;

typedef struct ProbeFactory {
    IClassFactory iface;
    volatile LONG references;
} ProbeFactory;

static HRESULT STDMETHODCALLTYPE probe_query_interface(
    NexaCompatProbe *self, REFIID iid, void **object
);
static ULONG STDMETHODCALLTYPE probe_add_ref(NexaCompatProbe *self);
static ULONG STDMETHODCALLTYPE probe_release(NexaCompatProbe *self);
static HRESULT STDMETHODCALLTYPE probe_transform_value(
    NexaCompatProbe *self, LONG input, LONG *output
);

static const NexaCompatProbeVtbl probe_vtable = {
    probe_query_interface,
    probe_add_ref,
    probe_release,
    probe_transform_value
};

static HRESULT STDMETHODCALLTYPE factory_query_interface(
    IClassFactory *self, REFIID iid, void **object
);
static ULONG STDMETHODCALLTYPE factory_add_ref(IClassFactory *self);
static ULONG STDMETHODCALLTYPE factory_release(IClassFactory *self);
static HRESULT STDMETHODCALLTYPE factory_create_instance(
    IClassFactory *self, IUnknown *outer, REFIID iid, void **object
);
static HRESULT STDMETHODCALLTYPE factory_lock_server(IClassFactory *self, BOOL lock);

static const IClassFactoryVtbl factory_vtable = {
    factory_query_interface,
    factory_add_ref,
    factory_release,
    factory_create_instance,
    factory_lock_server
};

static HRESULT STDMETHODCALLTYPE probe_query_interface(
    NexaCompatProbe *self, REFIID iid, void **object
) {
    if (object == NULL) return E_POINTER;
    *object = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_NexaCompatProbe)) {
        *object = self;
        self->lpVtbl->AddRef(self);
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE probe_add_ref(NexaCompatProbe *self) {
    ProbeObject *object = (ProbeObject *)self;
    return (ULONG)InterlockedIncrement(&object->references);
}

static ULONG STDMETHODCALLTYPE probe_release(NexaCompatProbe *self) {
    ProbeObject *object = (ProbeObject *)self;
    LONG references = InterlockedDecrement(&object->references);
    if (references == 0) {
        HeapFree(GetProcessHeap(), 0, object);
        return 0;
    }
    return (ULONG)references;
}

static HRESULT STDMETHODCALLTYPE probe_transform_value(
    NexaCompatProbe *self, LONG input, LONG *output
) {
    (void)self;
    if (output == NULL) return E_POINTER;
    if (input > 1073741823L || input < -1073741824L) {
        return HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW);
    }
    *output = input * 2 + 1;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE factory_query_interface(
    IClassFactory *self, REFIID iid, void **object
) {
    if (object == NULL) return E_POINTER;
    *object = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IClassFactory)) {
        *object = self;
        self->lpVtbl->AddRef(self);
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE factory_add_ref(IClassFactory *self) {
    ProbeFactory *factory = (ProbeFactory *)self;
    return (ULONG)InterlockedIncrement(&factory->references);
}

static ULONG STDMETHODCALLTYPE factory_release(IClassFactory *self) {
    ProbeFactory *factory = (ProbeFactory *)self;
    LONG references = InterlockedDecrement(&factory->references);
    /*
     * The test owns the static factory for the process lifetime. COM references
     * are still counted and balanced; the object storage is not heap-owned.
     */
    return references > 0 ? (ULONG)references : 0;
}

static HRESULT STDMETHODCALLTYPE factory_create_instance(
    IClassFactory *self, IUnknown *outer, REFIID iid, void **object
) {
    (void)self;
    if (object == NULL) return E_POINTER;
    *object = NULL;
    if (outer != NULL) return CLASS_E_NOAGGREGATION;

    ProbeObject *instance = (ProbeObject *)HeapAlloc(
        GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*instance)
    );
    if (instance == NULL) return E_OUTOFMEMORY;

    instance->iface.lpVtbl = &probe_vtable;
    instance->references = 1;
    HRESULT result = instance->iface.lpVtbl->QueryInterface(
        &instance->iface, iid, object
    );
    instance->iface.lpVtbl->Release(&instance->iface);
    return result;
}

static HRESULT STDMETHODCALLTYPE factory_lock_server(IClassFactory *self, BOOL lock) {
    if (lock) {
        factory_add_ref(self);
    } else {
        factory_release(self);
    }
    return S_OK;
}

static int report_hresult(const char *operation, HRESULT result) {
    fprintf(stderr, "%s failed (HRESULT 0x%08lx)\n",
            operation, (unsigned long)result);
    return 1;
}

int main(void) {
    HRESULT result = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (FAILED(result)) return report_hresult("CoInitializeEx", result);

    ProbeFactory factory;
    factory.iface.lpVtbl = &factory_vtable;
    factory.references = 1;

    DWORD registration_cookie = 0;
    result = CoRegisterClassObject(
        &CLSID_NexaCompatProbe,
        (IUnknown *)&factory.iface,
        CLSCTX_LOCAL_SERVER,
        REGCLS_MULTIPLEUSE,
        &registration_cookie
    );
    if (FAILED(result)) {
        CoUninitialize();
        return report_hresult("CoRegisterClassObject", result);
    }
    if (registration_cookie == 0) {
        CoRevokeClassObject(registration_cookie);
        CoUninitialize();
        fprintf(stderr, "CoRegisterClassObject returned an empty registration cookie\n");
        return 1;
    }

    NexaCompatProbe *probe = NULL;
    result = CoCreateInstance(
        &CLSID_NexaCompatProbe,
        NULL,
        CLSCTX_LOCAL_SERVER,
        &IID_NexaCompatProbe,
        (void **)&probe
    );
    if (FAILED(result) || probe == NULL) {
        CoRevokeClassObject(registration_cookie);
        CoUninitialize();
        return report_hresult("CoCreateInstance(custom class)", result);
    }

    LONG transformed = 0;
    result = probe->lpVtbl->TransformValue(probe, 41, &transformed);
    if (FAILED(result) || transformed != 83) {
        probe->lpVtbl->Release(probe);
        CoRevokeClassObject(registration_cookie);
        CoUninitialize();
        return report_hresult("Custom COM interface method dispatch", result);
    }

    IUnknown *unknown = NULL;
    result = probe->lpVtbl->QueryInterface(
        probe, &IID_IUnknown, (void **)&unknown
    );
    if (FAILED(result) || unknown == NULL) {
        probe->lpVtbl->Release(probe);
        CoRevokeClassObject(registration_cookie);
        CoUninitialize();
        return report_hresult("QueryInterface(IUnknown)", result);
    }
    unknown->lpVtbl->Release(unknown);
    probe->lpVtbl->Release(probe);

    result = CoRevokeClassObject(registration_cookie);
    if (FAILED(result)) {
        CoUninitialize();
        return report_hresult("CoRevokeClassObject", result);
    }

    CoUninitialize();
    puts(COM_ACTIVATION_SUCCESS);
    fflush(stdout);
    return 0;
}

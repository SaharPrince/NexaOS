#define COBJMACROS
#include <windows.h>
#include <objbase.h>

static const CLSID CLSID_NexaInprocProbe = {
    0xf2d74a63, 0x4a12, 0x4f76,
    {0x8b, 0x1c, 0x3f, 0x86, 0xa2, 0xe9, 0x31, 0x10}
};

typedef struct NexaInprocObject {
    IUnknown iface;
    volatile LONG references;
} NexaInprocObject;

typedef struct NexaInprocFactory {
    IClassFactory iface;
    volatile LONG references;
} NexaInprocFactory;

static volatile LONG active_objects = 0;

static HRESULT STDMETHODCALLTYPE object_query_interface(
    IUnknown *self, REFIID iid, void **object
);
static ULONG STDMETHODCALLTYPE object_add_ref(IUnknown *self);
static ULONG STDMETHODCALLTYPE object_release(IUnknown *self);

static const IUnknownVtbl object_vtable = {
    object_query_interface,
    object_add_ref,
    object_release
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

static NexaInprocFactory class_factory = {
    { &factory_vtable },
    1
};

static HRESULT STDMETHODCALLTYPE object_query_interface(
    IUnknown *self, REFIID iid, void **object
) {
    if (object == NULL) return E_POINTER;
    *object = NULL;
    if (!IsEqualIID(iid, &IID_IUnknown)) return E_NOINTERFACE;
    *object = self;
    self->lpVtbl->AddRef(self);
    return S_OK;
}

static ULONG STDMETHODCALLTYPE object_add_ref(IUnknown *self) {
    NexaInprocObject *instance = (NexaInprocObject *)self;
    return (ULONG)InterlockedIncrement(&instance->references);
}

static ULONG STDMETHODCALLTYPE object_release(IUnknown *self) {
    NexaInprocObject *instance = (NexaInprocObject *)self;
    LONG references = InterlockedDecrement(&instance->references);
    if (references == 0) {
        InterlockedDecrement(&active_objects);
        HeapFree(GetProcessHeap(), 0, instance);
        return 0;
    }
    return (ULONG)references;
}

static HRESULT STDMETHODCALLTYPE factory_query_interface(
    IClassFactory *self, REFIID iid, void **object
) {
    if (object == NULL) return E_POINTER;
    *object = NULL;
    if (!IsEqualIID(iid, &IID_IUnknown)
        && !IsEqualIID(iid, &IID_IClassFactory)) {
        return E_NOINTERFACE;
    }
    *object = self;
    self->lpVtbl->AddRef(self);
    return S_OK;
}

static ULONG STDMETHODCALLTYPE factory_add_ref(IClassFactory *self) {
    NexaInprocFactory *factory = (NexaInprocFactory *)self;
    return (ULONG)InterlockedIncrement(&factory->references);
}

static ULONG STDMETHODCALLTYPE factory_release(IClassFactory *self) {
    NexaInprocFactory *factory = (NexaInprocFactory *)self;
    LONG references = InterlockedDecrement(&factory->references);
    /* The factory is static; its baseline reference keeps its storage alive. */
    if (references < 1) {
        InterlockedExchange(&factory->references, 1);
        return 1;
    }
    return (ULONG)references;
}

static HRESULT STDMETHODCALLTYPE factory_create_instance(
    IClassFactory *self, IUnknown *outer, REFIID iid, void **object
) {
    (void)self;
    if (object == NULL) return E_POINTER;
    *object = NULL;
    if (outer != NULL) return CLASS_E_NOAGGREGATION;
    if (!IsEqualIID(iid, &IID_IUnknown)) return E_NOINTERFACE;

    NexaInprocObject *instance = (NexaInprocObject *)HeapAlloc(
        GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*instance)
    );
    if (instance == NULL) return E_OUTOFMEMORY;

    instance->iface.lpVtbl = &object_vtable;
    instance->references = 1;
    InterlockedIncrement(&active_objects);
    *object = &instance->iface;
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE factory_lock_server(
    IClassFactory *self, BOOL lock
) {
    if (lock) {
        self->lpVtbl->AddRef(self);
    } else {
        self->lpVtbl->Release(self);
    }
    return S_OK;
}

__declspec(dllexport) HRESULT WINAPI DllGetClassObject(
    REFCLSID class_id, REFIID interface_id, LPVOID *object
) {
    if (object == NULL) return E_POINTER;
    *object = NULL;
    if (!IsEqualCLSID(class_id, &CLSID_NexaInprocProbe)) {
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    return class_factory.iface.lpVtbl->QueryInterface(
        (IUnknown *)&class_factory.iface, interface_id, object
    );
}

__declspec(dllexport) HRESULT WINAPI DllCanUnloadNow(void) {
    LONG active = InterlockedCompareExchange(&active_objects, 0, 0);
    LONG factory_refs = InterlockedCompareExchange(
        &class_factory.references, 0, 0
    );
    return active == 0 && factory_refs == 1 ? S_OK : S_FALSE;
}

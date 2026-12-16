#define COBJMACROS
#include <windows.h>
#include <d3d10.h>
#include <d3d10misc.h>
#include <dxgi.h>
#include <stdio.h>

#define D3D10_SUCCESS "NEXAOS_D3D10_RENDER_READBACK_OK"
#define D3D10_UNAVAILABLE "NEXAOS_D3D10_UNAVAILABLE"

/* DXVK supplies D3D10 through d3d10core.dll. Resolve the core device
 * entrypoint at runtime, avoiding a static import on the absent d3d10.dll
 * front-end while exercising the actual D3D10 core rendering interface. */
typedef HRESULT (WINAPI *PFN_CREATE_DXGI_FACTORY)(REFIID riid, void **factory);
typedef HRESULT (WINAPI *PFN_D3D10_CORE_CREATE_DEVICE)(
    IDXGIFactory *factory,
    IDXGIAdapter *adapter,
    UINT flags,
    D3D_FEATURE_LEVEL feature_level,
    ID3D10Device **device
);

static const IID NEXAOS_IID_IDXGIFACTORY = {
    0x7b7166ec, 0x21c7, 0x44ae,
    {0xb2, 0x1a, 0xc9, 0xae, 0x32, 0x1a, 0xe3, 0x69}
};

static int fail_hresult(const char *operation, HRESULT result) {
    fprintf(stderr, "%s failed (HRESULT 0x%08lx)\n",
            operation, (unsigned long)result);
    return 1;
}

int main(void) {
    HMODULE dxgi_module = NULL;
    HMODULE d3d10_core_module = NULL;
    PFN_CREATE_DXGI_FACTORY create_factory = NULL;
    PFN_D3D10_CORE_CREATE_DEVICE create_device = NULL;
    IDXGIFactory *factory = NULL;
    IDXGIAdapter *adapter = NULL;
    ID3D10Device *device = NULL;
    ID3D10Texture2D *target = NULL;
    ID3D10Texture2D *staging = NULL;
    ID3D10RenderTargetView *target_view = NULL;
    HRESULT result;
    int exit_code = 1;
    int unavailable = 0;

    dxgi_module = LoadLibraryW(L"dxgi.dll");
    if (dxgi_module == NULL) {
        fprintf(stderr, "LoadLibraryW(dxgi.dll) failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }
    d3d10_core_module = LoadLibraryW(L"d3d10core.dll");
    if (d3d10_core_module == NULL) {
        fprintf(stderr, "LoadLibraryW(d3d10core.dll) failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }

    create_factory = (PFN_CREATE_DXGI_FACTORY)GetProcAddress(
        dxgi_module, "CreateDXGIFactory"
    );
    create_device = (PFN_D3D10_CORE_CREATE_DEVICE)GetProcAddress(
        d3d10_core_module, "D3D10CoreCreateDevice"
    );
    if (create_factory == NULL || create_device == NULL) {
        fprintf(stderr, "Required DXGI/D3D10Core export is missing "
                        "(CreateDXGIFactory=%p D3D10CoreCreateDevice=%p)\n",
                (void *)create_factory, (void *)create_device);
        goto cleanup;
    }
    fprintf(stderr, "D3D10_STAGE: DXGI and D3D10Core exports loaded\n");

    result = create_factory(&NEXAOS_IID_IDXGIFACTORY, (void **)&factory);
    if (FAILED(result) || factory == NULL) {
        fail_hresult("CreateDXGIFactory", result);
        goto cleanup;
    }
    fprintf(stderr, "D3D10_STAGE: DXGI factory created\n");

    result = IDXGIFactory_EnumAdapters(factory, 0, &adapter);
    if (FAILED(result) || adapter == NULL) {
        fail_hresult("IDXGIFactory::EnumAdapters(0)", result);
        goto cleanup;
    }
    fprintf(stderr, "D3D10_STAGE: DXGI adapter enumerated\n");

    result = create_device(factory, adapter, 0, D3D_FEATURE_LEVEL_10_0, &device);
    if (FAILED(result) || device == NULL) {
        if (result == DXGI_ERROR_UNSUPPORTED) {
            printf("%s (D3D10 core device creation is unsupported)\n",
                   D3D10_UNAVAILABLE);
            unavailable = 1;
            exit_code = 0;
            goto cleanup;
        }
        fail_hresult("D3D10CoreCreateDevice", result);
        goto cleanup;
    }
    fprintf(stderr, "D3D10_STAGE: D3D10 core device created\n");

    D3D10_TEXTURE2D_DESC desc;
    ZeroMemory(&desc, sizeof(desc));
    desc.Width = 32;
    desc.Height = 32;
    desc.MipLevels = 1;
    desc.ArraySize = 1;
    desc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    desc.SampleDesc.Count = 1;
    desc.Usage = D3D10_USAGE_DEFAULT;
    desc.BindFlags = D3D10_BIND_RENDER_TARGET;

    result = ID3D10Device_CreateTexture2D(device, &desc, NULL, &target);
    if (FAILED(result) || target == NULL) {
        fail_hresult("ID3D10Device::CreateTexture2D(target)", result);
        goto cleanup;
    }
    fprintf(stderr, "D3D10_STAGE: target texture created\n");

    result = ID3D10Device_CreateRenderTargetView(
        device, (ID3D10Resource *)target, NULL, &target_view
    );
    if (FAILED(result) || target_view == NULL) {
        fail_hresult("ID3D10Device::CreateRenderTargetView", result);
        goto cleanup;
    }
    fprintf(stderr, "D3D10_STAGE: render target view created\n");

    const FLOAT clear_color[4] = {0.125f, 0.25f, 0.5f, 1.0f};
    ID3D10Device_ClearRenderTargetView(device, target_view, clear_color);
    ID3D10Device_Flush(device);
    fprintf(stderr, "D3D10_STAGE: target clear and flush complete\n");

    D3D10_TEXTURE2D_DESC staging_desc = desc;
    staging_desc.Usage = D3D10_USAGE_STAGING;
    staging_desc.BindFlags = 0;
    staging_desc.CPUAccessFlags = D3D10_CPU_ACCESS_READ;
    staging_desc.MiscFlags = 0;
    result = ID3D10Device_CreateTexture2D(
        device, &staging_desc, NULL, &staging
    );
    if (FAILED(result) || staging == NULL) {
        fail_hresult("ID3D10Device::CreateTexture2D(staging)", result);
        goto cleanup;
    }
    fprintf(stderr, "D3D10_STAGE: staging texture created\n");

    ID3D10Device_CopyResource(
        device, (ID3D10Resource *)staging, (ID3D10Resource *)target
    );
    ID3D10Device_Flush(device);
    fprintf(stderr, "D3D10_STAGE: staging copy flushed\n");

    D3D10_MAPPED_TEXTURE2D mapped;
    ZeroMemory(&mapped, sizeof(mapped));
    result = ID3D10Texture2D_Map(staging, 0, D3D10_MAP_READ, 0, &mapped);
    if (FAILED(result)) {
        fail_hresult("ID3D10Texture2D::Map", result);
        goto cleanup;
    }
    if (mapped.pData == NULL || mapped.RowPitch < 4) {
        ID3D10Texture2D_Unmap(staging, 0);
        fprintf(stderr, "D3D10 readback returned an invalid mapped texture\n");
        goto cleanup;
    }

    const BYTE *pixel = (const BYTE *)mapped.pData;
    const BYTE red = pixel[0];
    const BYTE green = pixel[1];
    const BYTE blue = pixel[2];
    const BYTE alpha = pixel[3];
    ID3D10Texture2D_Unmap(staging, 0);
    fprintf(stderr, "D3D10_STAGE: staging readback copied to CPU\n");

    if (red < 31 || red > 33 || green < 63 || green > 65
        || blue < 127 || blue > 129 || alpha < 254) {
        fprintf(stderr,
                "D3D10 pixel mismatch: expected about (32,64,128,255), "
                "received (%u,%u,%u,%u)\n",
                (unsigned int)red, (unsigned int)green,
                (unsigned int)blue, (unsigned int)alpha);
        goto cleanup;
    }

    exit_code = 0;
cleanup:
    if (target_view != NULL) ID3D10RenderTargetView_Release(target_view);
    if (staging != NULL) ID3D10Texture2D_Release(staging);
    if (target != NULL) ID3D10Texture2D_Release(target);
    if (device != NULL) ID3D10Device_Release(device);
    if (adapter != NULL) IDXGIAdapter_Release(adapter);
    if (factory != NULL) IDXGIFactory_Release(factory);
    if (d3d10_core_module != NULL) FreeLibrary(d3d10_core_module);
    if (dxgi_module != NULL) FreeLibrary(dxgi_module);

    if (exit_code == 0 && !unavailable) {
        puts(D3D10_SUCCESS);
        fflush(stdout);
    }
    return exit_code;
}

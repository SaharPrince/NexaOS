#define COBJMACROS
#include <windows.h>
#include <d3d11.h>
#include <dxgi.h>
#include <stdio.h>
#include <string.h>

#define D3D11_SUCCESS "NEXAOS_D3D11_RENDER_READBACK_OK"
#define D3D11_UNAVAILABLE "NEXAOS_D3D11_UNAVAILABLE"

static int fail_hresult(const char *operation, HRESULT result) {
    fprintf(stderr, "%s failed (HRESULT 0x%08lx)\n",
            operation, (unsigned long)result);
    return 1;
}

int main(void) {
    const D3D_FEATURE_LEVEL requested_levels[] = {
        D3D_FEATURE_LEVEL_11_0,
        D3D_FEATURE_LEVEL_10_1,
        D3D_FEATURE_LEVEL_10_0
    };
    D3D_FEATURE_LEVEL obtained_level = 0;
    ID3D11Device *device = NULL;
    ID3D11DeviceContext *context = NULL;

    HRESULT result = D3D11CreateDevice(
        NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0,
        requested_levels,
        (UINT)(sizeof(requested_levels) / sizeof(requested_levels[0])),
        D3D11_SDK_VERSION, &device, &obtained_level, &context
    );
    if (FAILED(result) || device == NULL || context == NULL) {
        printf("%s (device creation HRESULT 0x%08lx)\n",
               D3D11_UNAVAILABLE, (unsigned long)result);
        if (context != NULL) ID3D11DeviceContext_Release(context);
        if (device != NULL) ID3D11Device_Release(device);
        return 0;
    }

    D3D11_TEXTURE2D_DESC description;
    ZeroMemory(&description, sizeof(description));
    description.Width = 32;
    description.Height = 32;
    description.MipLevels = 1;
    description.ArraySize = 1;
    description.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    description.SampleDesc.Count = 1;
    description.Usage = D3D11_USAGE_DEFAULT;
    description.BindFlags = D3D11_BIND_RENDER_TARGET;

    ID3D11Texture2D *target = NULL;
    ID3D11RenderTargetView *target_view = NULL;
    ID3D11Texture2D *staging = NULL;

    result = ID3D11Device_CreateTexture2D(
        device, &description, NULL, &target
    );
    if (FAILED(result) || target == NULL) {
        if (context != NULL) ID3D11DeviceContext_Release(context);
        ID3D11Device_Release(device);
        return fail_hresult("ID3D11Device::CreateTexture2D(target)", result);
    }

    result = ID3D11Device_CreateRenderTargetView(
        device, (ID3D11Resource *)target, NULL, &target_view
    );
    if (FAILED(result) || target_view == NULL) {
        ID3D11Texture2D_Release(target);
        ID3D11DeviceContext_Release(context);
        ID3D11Device_Release(device);
        return fail_hresult("CreateRenderTargetView", result);
    }

    const FLOAT color[4] = {1.0f, 0.25f, 0.5f, 1.0f};
    ID3D11DeviceContext_ClearRenderTargetView(context, target_view, color);

    description.Usage = D3D11_USAGE_STAGING;
    description.BindFlags = 0;
    description.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    result = ID3D11Device_CreateTexture2D(
        device, &description, NULL, &staging
    );
    if (FAILED(result) || staging == NULL) {
        ID3D11RenderTargetView_Release(target_view);
        ID3D11Texture2D_Release(target);
        ID3D11DeviceContext_Release(context);
        ID3D11Device_Release(device);
        return fail_hresult("CreateTexture2D(staging)", result);
    }

    ID3D11DeviceContext_CopyResource(
        context, (ID3D11Resource *)staging, (ID3D11Resource *)target
    );
    ID3D11DeviceContext_Flush(context);

    D3D11_MAPPED_SUBRESOURCE mapped;
    ZeroMemory(&mapped, sizeof(mapped));
    result = ID3D11DeviceContext_Map(
        context, (ID3D11Resource *)staging, 0, D3D11_MAP_READ, 0, &mapped
    );
    if (FAILED(result) || mapped.pData == NULL || mapped.RowPitch < 4) {
        ID3D11Texture2D_Release(staging);
        ID3D11RenderTargetView_Release(target_view);
        ID3D11Texture2D_Release(target);
        ID3D11DeviceContext_Release(context);
        ID3D11Device_Release(device);
        return fail_hresult("ID3D11DeviceContext::Map", result);
    }

    const BYTE *pixel = (const BYTE *)mapped.pData;
    const BOOL pixel_matches =
        pixel[0] >= 254 && pixel[1] >= 63 && pixel[1] <= 65
        && pixel[2] >= 127 && pixel[2] <= 129 && pixel[3] >= 254;
    ID3D11DeviceContext_Unmap(context, (ID3D11Resource *)staging, 0);

    ID3D11Texture2D_Release(staging);
    ID3D11RenderTargetView_Release(target_view);
    ID3D11Texture2D_Release(target);
    ID3D11DeviceContext_Release(context);
    ID3D11Device_Release(device);

    if (!pixel_matches) {
        fprintf(stderr, "D3D11 staging texture pixel did not match the clear color\n");
        return 1;
    }

    printf("%s (feature level 0x%04x)\n", D3D11_SUCCESS, (unsigned int)obtained_level);
    fflush(stdout);
    return 0;
}

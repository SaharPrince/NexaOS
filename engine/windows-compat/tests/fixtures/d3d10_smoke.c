#define COBJMACROS
#include <windows.h>
#include <d3d10.h>
#include <d3d10misc.h>
#include <dxgi.h>
#include <stdio.h>

#define D3D10_SUCCESS "NEXAOS_D3D10_RENDER_READBACK_OK"
#define D3D10_UNAVAILABLE "NEXAOS_D3D10_UNAVAILABLE"

static int fail_hresult(const char *operation, HRESULT result) {
    fprintf(stderr, "%s failed (HRESULT 0x%08lx)\n", operation, (unsigned long)result);
    return 1;
}

int main(void) {
    ID3D10Device *device = NULL;
    ID3D10Texture2D *target = NULL, *staging = NULL;
    ID3D10RenderTargetView *target_view = NULL;
    HRESULT result = D3D10CreateDevice(NULL, D3D10_DRIVER_TYPE_HARDWARE, NULL, 0,
                                        D3D10_SDK_VERSION, &device);
    if (FAILED(result) || device == NULL) {
        if (result == DXGI_ERROR_UNSUPPORTED) {
            printf("%s (device creation is unsupported)\n", D3D10_UNAVAILABLE);
            return 0;
        }
        return fail_hresult("D3D10CreateDevice", result);
    }
    fprintf(stderr, "D3D10_STAGE: device created\n");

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
        fail_hresult("CreateTexture2D(target)", result);
        goto cleanup;
    }
    fprintf(stderr, "D3D10_STAGE: target texture created\n");
    result = ID3D10Device_CreateRenderTargetView(device, (ID3D10Resource *)target,
                                                  NULL, &target_view);
    if (FAILED(result) || target_view == NULL) {
        fail_hresult("CreateRenderTargetView", result);
        goto cleanup;
    }
    fprintf(stderr, "D3D10_STAGE: render target view created\n");

    const FLOAT clear_color[4] = {0.125f, 0.25f, 0.5f, 1.0f};
    ID3D10Device_ClearRenderTargetView(device, target_view, clear_color);
    ID3D10Device_Flush(device);
    fprintf(stderr, "D3D10_STAGE: render target cleared and flushed\n");

    D3D10_TEXTURE2D_DESC staging_desc = desc;
    staging_desc.Usage = D3D10_USAGE_STAGING;
    staging_desc.BindFlags = 0;
    staging_desc.CPUAccessFlags = D3D10_CPU_ACCESS_READ;
    staging_desc.MiscFlags = 0;
    result = ID3D10Device_CreateTexture2D(device, &staging_desc, NULL, &staging);
    if (FAILED(result) || staging == NULL) {
        fail_hresult("CreateTexture2D(staging)", result);
        goto cleanup;
    }
    fprintf(stderr, "D3D10_STAGE: staging texture created\n");

    ID3D10Device_CopyResource(device, (ID3D10Resource *)staging,
                              (ID3D10Resource *)target);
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
    const BYTE red = pixel[0], green = pixel[1], blue = pixel[2], alpha = pixel[3];
    ID3D10Texture2D_Unmap(staging, 0);
    fprintf(stderr, "D3D10_STAGE: staging texture mapped and copied to CPU\n");

    if (red < 31 || red > 33 || green < 63 || green > 65
        || blue < 127 || blue > 129 || alpha < 254) {
        fprintf(stderr, "D3D10 pixel mismatch: expected about (32,64,128,255), "
                        "received (%u,%u,%u,%u)\n",
                (unsigned int)red, (unsigned int)green,
                (unsigned int)blue, (unsigned int)alpha);
        goto cleanup;
    }

    ID3D10RenderTargetView_Release(target_view);
    ID3D10Texture2D_Release(staging);
    ID3D10Texture2D_Release(target);
    ID3D10Device_Release(device);
    puts(D3D10_SUCCESS);
    fflush(stdout);
    return 0;

cleanup:
    if (target_view != NULL) ID3D10RenderTargetView_Release(target_view);
    if (staging != NULL) ID3D10Texture2D_Release(staging);
    if (target != NULL) ID3D10Texture2D_Release(target);
    if (device != NULL) ID3D10Device_Release(device);
    return 1;
}

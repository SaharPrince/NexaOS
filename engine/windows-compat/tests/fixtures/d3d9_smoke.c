#define COBJMACROS
#include <windows.h>
#include <d3d9.h>
#include <stdio.h>

#define D3D9_SUCCESS "NEXAOS_D3D9_RENDER_READBACK_OK"

static int fail_hresult(const char *operation, HRESULT result) {
    fprintf(stderr, "%s failed (HRESULT 0x%08lx)\n",
            operation, (unsigned long)result);
    return 1;
}

int main(void) {
    IDirect3D9 *direct3d = Direct3DCreate9(D3D_SDK_VERSION);
    if (direct3d == NULL) {
        fprintf(stderr, "Direct3DCreate9 returned NULL\n");
        return 1;
    }

    HWND window = CreateWindowExW(
        0, L"STATIC", L"NexaOS Direct3D 9 fixture",
        WS_POPUP, 0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL
    );
    if (window == NULL) {
        IDirect3D9_Release(direct3d);
        fprintf(stderr, "CreateWindowExW failed (error %lu)\n",
                (unsigned long)GetLastError());
        return 1;
    }
    ShowWindow(window, SW_SHOW);

    D3DPRESENT_PARAMETERS parameters;
    ZeroMemory(&parameters, sizeof(parameters));
    parameters.BackBufferWidth = 64;
    parameters.BackBufferHeight = 64;
    parameters.BackBufferFormat = D3DFMT_X8R8G8B8;
    parameters.BackBufferCount = 1;
    parameters.SwapEffect = D3DSWAPEFFECT_DISCARD;
    parameters.hDeviceWindow = window;
    parameters.Windowed = TRUE;
    parameters.PresentationInterval = D3DPRESENT_INTERVAL_IMMEDIATE;

    IDirect3DDevice9 *device = NULL;
    HRESULT result = IDirect3D9_CreateDevice(
        direct3d, D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, window,
        D3DCREATE_SOFTWARE_VERTEXPROCESSING, &parameters, &device
    );
    if (FAILED(result) || device == NULL) {
        DestroyWindow(window);
        IDirect3D9_Release(direct3d);
        return fail_hresult("IDirect3D9::CreateDevice", result);
    }

    const D3DCOLOR expected = D3DCOLOR_XRGB(20, 40, 60);
    result = IDirect3DDevice9_Clear(
        device, 0, NULL, D3DCLEAR_TARGET, expected, 1.0f, 0
    );
    if (FAILED(result)) {
        IDirect3DDevice9_Release(device);
        DestroyWindow(window);
        IDirect3D9_Release(direct3d);
        return fail_hresult("IDirect3DDevice9::Clear", result);
    }

    IDirect3DSurface9 *back_buffer = NULL;
    IDirect3DSurface9 *readback = NULL;
    result = IDirect3DDevice9_GetBackBuffer(
        device, 0, 0, D3DBACKBUFFER_TYPE_MONO, &back_buffer
    );
    if (FAILED(result) || back_buffer == NULL) {
        IDirect3DDevice9_Release(device);
        DestroyWindow(window);
        IDirect3D9_Release(direct3d);
        return fail_hresult("IDirect3DDevice9::GetBackBuffer", result);
    }

    result = IDirect3DDevice9_CreateOffscreenPlainSurface(
        device, 64, 64, D3DFMT_X8R8G8B8, D3DPOOL_SYSTEMMEM,
        &readback, NULL
    );
    if (FAILED(result) || readback == NULL) {
        IDirect3DSurface9_Release(back_buffer);
        IDirect3DDevice9_Release(device);
        DestroyWindow(window);
        IDirect3D9_Release(direct3d);
        return fail_hresult("CreateOffscreenPlainSurface", result);
    }

    result = IDirect3DDevice9_GetRenderTargetData(device, back_buffer, readback);
    if (FAILED(result)) {
        IDirect3DSurface9_Release(readback);
        IDirect3DSurface9_Release(back_buffer);
        IDirect3DDevice9_Release(device);
        DestroyWindow(window);
        IDirect3D9_Release(direct3d);
        return fail_hresult("GetRenderTargetData", result);
    }

    D3DLOCKED_RECT locked;
    result = IDirect3DSurface9_LockRect(
        readback, &locked, NULL, D3DLOCK_READONLY
    );
    if (FAILED(result)) {
        IDirect3DSurface9_Release(readback);
        IDirect3DSurface9_Release(back_buffer);
        IDirect3DDevice9_Release(device);
        DestroyWindow(window);
        IDirect3D9_Release(direct3d);
        return fail_hresult("IDirect3DSurface9::LockRect", result);
    }

    const DWORD actual = *(const DWORD *)locked.pBits;
    IDirect3DSurface9_UnlockRect(readback);
    if ((actual & 0x00ffffffUL) != ((DWORD)expected & 0x00ffffffUL)) {
        fprintf(stderr, "D3D9 pixel mismatch: expected 0x%08lx, got 0x%08lx\n",
                (unsigned long)expected, (unsigned long)actual);
        IDirect3DSurface9_Release(readback);
        IDirect3DSurface9_Release(back_buffer);
        IDirect3DDevice9_Release(device);
        DestroyWindow(window);
        IDirect3D9_Release(direct3d);
        return 1;
    }

    result = IDirect3DDevice9_Present(device, NULL, NULL, NULL, NULL);
    IDirect3DSurface9_Release(readback);
    IDirect3DSurface9_Release(back_buffer);
    IDirect3DDevice9_Release(device);
    DestroyWindow(window);
    IDirect3D9_Release(direct3d);
    if (FAILED(result)) {
        return fail_hresult("IDirect3DDevice9::Present", result);
    }

    puts(D3D9_SUCCESS);
    fflush(stdout);
    return 0;
}

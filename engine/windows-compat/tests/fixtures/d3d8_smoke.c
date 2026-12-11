#define COBJMACROS
#include <windows.h>
#include <d3d8.h>
#include <stdio.h>

#define D3D8_SUCCESS "NEXAOS_D3D8_RENDER_READBACK_OK"

typedef IDirect3D8 *(WINAPI *Direct3DCreate8Function)(UINT);

static int fail_hresult(const char *operation, HRESULT result) {
    fprintf(stderr, "%s failed (HRESULT 0x%08lx)\n",
            operation, (unsigned long)result);
    return 1;
}

int main(void) {
    HMODULE d3d8_module = NULL;
    IDirect3D8 *direct3d = NULL;
    IDirect3DDevice8 *device = NULL;
    IDirect3DSurface8 *back_buffer = NULL;
    IDirect3DSurface8 *readback = NULL;
    HWND window = NULL;
    D3DLOCKED_RECT locked;
    BOOL surface_locked = FALSE;
    int exit_code = 1;
    HRESULT result;

    d3d8_module = LoadLibraryW(L"d3d8.dll");
    if (d3d8_module == NULL) {
        fprintf(stderr, "LoadLibraryW(d3d8.dll) failed (error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }

    Direct3DCreate8Function create_direct3d8 =
        (Direct3DCreate8Function)GetProcAddress(d3d8_module, "Direct3DCreate8");
    if (create_direct3d8 == NULL) {
        fprintf(stderr, "GetProcAddress(Direct3DCreate8) failed (error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }

    direct3d = create_direct3d8(D3D_SDK_VERSION);
    if (direct3d == NULL) {
        fprintf(stderr, "Direct3DCreate8 returned NULL\n");
        goto cleanup;
    }

    window = CreateWindowExW(
        0, L"STATIC", L"NexaOS Direct3D 8 fixture",
        WS_POPUP, 0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL
    );
    if (window == NULL) {
        fprintf(stderr, "CreateWindowExW failed (error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }
    ShowWindow(window, SW_SHOW);

    D3DPRESENT_PARAMETERS parameters;
    ZeroMemory(&parameters, sizeof(parameters));
    parameters.BackBufferWidth = 64;
    parameters.BackBufferHeight = 64;
    parameters.BackBufferFormat = D3DFMT_X8R8G8B8;
    parameters.BackBufferCount = 1;
    parameters.MultiSampleType = D3DMULTISAMPLE_NONE;
    parameters.SwapEffect = D3DSWAPEFFECT_DISCARD;
    parameters.hDeviceWindow = window;
    parameters.Windowed = TRUE;

    result = IDirect3D8_CreateDevice(
        direct3d, D3DADAPTER_DEFAULT, D3DDEVTYPE_HAL, window,
        D3DCREATE_SOFTWARE_VERTEXPROCESSING, &parameters, &device
    );
    if (FAILED(result) || device == NULL) {
        fail_hresult("IDirect3D8::CreateDevice", result);
        goto cleanup;
    }

    const D3DCOLOR expected = D3DCOLOR_XRGB(20, 40, 60);
    result = IDirect3DDevice8_Clear(
        device, 0, NULL, D3DCLEAR_TARGET, expected, 1.0f, 0
    );
    if (FAILED(result)) {
        fail_hresult("IDirect3DDevice8::Clear", result);
        goto cleanup;
    }

    result = IDirect3DDevice8_GetBackBuffer(
        device, 0, D3DBACKBUFFER_TYPE_MONO, &back_buffer
    );
    if (FAILED(result) || back_buffer == NULL) {
        fail_hresult("IDirect3DDevice8::GetBackBuffer", result);
        goto cleanup;
    }

    result = IDirect3DDevice8_CreateImageSurface(
        device, 64, 64, D3DFMT_X8R8G8B8, &readback
    );
    if (FAILED(result) || readback == NULL) {
        fail_hresult("IDirect3DDevice8::CreateImageSurface", result);
        goto cleanup;
    }

    result = IDirect3DDevice8_CopyRects(
        device, back_buffer, NULL, 0, readback, NULL
    );
    if (FAILED(result)) {
        fail_hresult("IDirect3DDevice8::CopyRects", result);
        goto cleanup;
    }

    result = IDirect3DSurface8_LockRect(
        readback, &locked, NULL, D3DLOCK_READONLY
    );
    if (FAILED(result)) {
        fail_hresult("IDirect3DSurface8::LockRect", result);
        goto cleanup;
    }
    surface_locked = TRUE;

    const DWORD actual = *(const DWORD *)locked.pBits;
    IDirect3DSurface8_UnlockRect(readback);
    surface_locked = FALSE;
    if ((actual & 0x00ffffffUL) != ((DWORD)expected & 0x00ffffffUL)) {
        fprintf(stderr, "D3D8 pixel mismatch: expected 0x%08lx, got 0x%08lx\n",
                (unsigned long)expected, (unsigned long)actual);
        goto cleanup;
    }

    result = IDirect3DDevice8_Present(device, NULL, NULL, NULL, NULL);
    if (FAILED(result)) {
        fail_hresult("IDirect3DDevice8::Present", result);
        goto cleanup;
    }

    puts(D3D8_SUCCESS);
    fflush(stdout);
    exit_code = 0;

cleanup:
    if (surface_locked && readback != NULL) {
        IDirect3DSurface8_UnlockRect(readback);
    }
    if (readback != NULL) {
        IDirect3DSurface8_Release(readback);
    }
    if (back_buffer != NULL) {
        IDirect3DSurface8_Release(back_buffer);
    }
    if (device != NULL) {
        IDirect3DDevice8_Release(device);
    }
    if (window != NULL) {
        DestroyWindow(window);
    }
    if (direct3d != NULL) {
        IDirect3D8_Release(direct3d);
    }
    if (d3d8_module != NULL) {
        FreeLibrary(d3d8_module);
    }
    return exit_code;
}

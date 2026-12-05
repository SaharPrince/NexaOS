#define COBJMACROS
#include <windows.h>
#include <d3d11.h>
#include <d3dcompiler.h>
#include <dxgi.h>
#include <stdio.h>

#define D3D11_SUCCESS "NEXAOS_D3D11_SHADER_OFFSCREEN_READBACK_OK"
#define D3D11_UNAVAILABLE "NEXAOS_D3D11_UNAVAILABLE"

typedef HRESULT (WINAPI *PFN_D3DCOMPILE)(
    LPCVOID source_data, SIZE_T source_size, LPCSTR source_name,
    const D3D_SHADER_MACRO *defines, ID3DInclude *include_handler,
    LPCSTR entry_point, LPCSTR target, UINT flags1, UINT flags2,
    ID3DBlob **code, ID3DBlob **errors
);
typedef struct NEXAOS_VERTEX { FLOAT position[2]; } NEXAOS_VERTEX;

static int fail_hresult(const char *operation, HRESULT result) {
    fprintf(stderr, "%s failed (HRESULT 0x%08lx)\n", operation, (unsigned long)result);
    return 1;
}
static void print_shader_errors(ID3DBlob *errors) {
    if (errors != NULL && ID3D10Blob_GetBufferSize(errors) > 0) {
        fwrite(ID3D10Blob_GetBufferPointer(errors), 1,
               ID3D10Blob_GetBufferSize(errors), stderr);
    }
}

int main(void) {
    static const char vertex_source[] =
        "struct VS_INPUT { float2 position : POSITION; };\n"
        "struct VS_OUTPUT { float4 position : SV_POSITION; };\n"
        "VS_OUTPUT vs_main(VS_INPUT input) {\n"
        "    VS_OUTPUT output;\n"
        "    output.position = float4(input.position, 0.0f, 1.0f);\n"
        "    return output;\n"
        "}\n";
    static const char pixel_source[] =
        "float4 ps_main() : SV_TARGET {\n"
        "    return float4(0.25f, 0.50f, 0.75f, 1.0f);\n"
        "}\n";
    static const NEXAOS_VERTEX vertices[3] = {
        {{-0.8f, -0.8f}}, {{0.8f, -0.8f}}, {{0.0f, 0.8f}}
    };
    const D3D_FEATURE_LEVEL requested_levels[] = {
        D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_1, D3D_FEATURE_LEVEL_10_0
    };

    HRESULT result = E_FAIL;
    int exit_code = 1, unavailable = 0;
    BOOL texture_mapped = FALSE;
    HMODULE compiler_module = NULL;
    PFN_D3DCOMPILE compile_shader = NULL;
    ID3D11Device *device = NULL;
    ID3D11DeviceContext *context = NULL;
    ID3D11Texture2D *target = NULL, *staging = NULL;
    ID3D11RenderTargetView *render_target = NULL;
    ID3D11VertexShader *vertex_shader = NULL;
    ID3D11PixelShader *pixel_shader = NULL;
    ID3D11InputLayout *input_layout = NULL;
    ID3D11Buffer *vertex_buffer = NULL;
    ID3D11RasterizerState *rasterizer = NULL;
    ID3DBlob *vertex_bytecode = NULL, *pixel_bytecode = NULL, *shader_errors = NULL;
    D3D11_MAPPED_SUBRESOURCE mapped;
    D3D_FEATURE_LEVEL obtained_level = 0;
    ZeroMemory(&mapped, sizeof(mapped));

    /* Off-screen rendering preserves real HLSL and GPU readback coverage while
     * avoiding X11, display EDID, and swap-chain presentation dependencies. */
    result = D3D11CreateDevice(
        NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0,
        requested_levels,
        (UINT)(sizeof(requested_levels) / sizeof(requested_levels[0])),
        D3D11_SDK_VERSION, &device, &obtained_level, &context
    );
    if (FAILED(result) || device == NULL || context == NULL) {
        if (result == DXGI_ERROR_UNSUPPORTED) {
            printf("%s (D3D11 device creation is unsupported)\n", D3D11_UNAVAILABLE);
            unavailable = 1;
            exit_code = 0;
        } else {
            fail_hresult("D3D11CreateDevice", result);
        }
        goto cleanup;
    }
    fprintf(stderr, "D3D11_STAGE: device created\n");

    D3D11_TEXTURE2D_DESC target_description;
    ZeroMemory(&target_description, sizeof(target_description));
    target_description.Width = 64;
    target_description.Height = 64;
    target_description.MipLevels = 1;
    target_description.ArraySize = 1;
    target_description.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    target_description.SampleDesc.Count = 1;
    target_description.Usage = D3D11_USAGE_DEFAULT;
    target_description.BindFlags = D3D11_BIND_RENDER_TARGET;
    result = ID3D11Device_CreateTexture2D(device, &target_description, NULL, &target);
    if (FAILED(result) || target == NULL) {
        fail_hresult("ID3D11Device::CreateTexture2D(target)", result);
        goto cleanup;
    }
    result = ID3D11Device_CreateRenderTargetView(
        device, (ID3D11Resource *)target, NULL, &render_target
    );
    if (FAILED(result) || render_target == NULL) {
        fail_hresult("ID3D11Device::CreateRenderTargetView", result);
        goto cleanup;
    }
    fprintf(stderr, "D3D11_STAGE: off-screen render target created\n");

    compiler_module = LoadLibraryW(L"d3dcompiler_47.dll");
    if (compiler_module == NULL) {
        fprintf(stderr, "LoadLibraryW(d3dcompiler_47.dll) failed (error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }
    compile_shader = (PFN_D3DCOMPILE)GetProcAddress(compiler_module, "D3DCompile");
    if (compile_shader == NULL) {
        fprintf(stderr, "d3dcompiler_47.dll does not export D3DCompile\n");
        goto cleanup;
    }
    result = compile_shader(
        vertex_source, sizeof(vertex_source) - 1, "nexaos_d3d11_smoke.hlsl",
        NULL, NULL, "vs_main", "vs_4_0", D3DCOMPILE_ENABLE_STRICTNESS, 0,
        &vertex_bytecode, &shader_errors
    );
    if (FAILED(result) || vertex_bytecode == NULL) {
        print_shader_errors(shader_errors);
        fail_hresult("D3DCompile(vertex shader vs_4_0)", result);
        goto cleanup;
    }
    if (shader_errors != NULL) {
        ID3D10Blob_Release(shader_errors);
        shader_errors = NULL;
    }
    result = compile_shader(
        pixel_source, sizeof(pixel_source) - 1, "nexaos_d3d11_smoke.hlsl",
        NULL, NULL, "ps_main", "ps_4_0", D3DCOMPILE_ENABLE_STRICTNESS, 0,
        &pixel_bytecode, &shader_errors
    );
    if (FAILED(result) || pixel_bytecode == NULL) {
        print_shader_errors(shader_errors);
        fail_hresult("D3DCompile(pixel shader ps_4_0)", result);
        goto cleanup;
    }
    if (shader_errors != NULL) {
        ID3D10Blob_Release(shader_errors);
        shader_errors = NULL;
    }
    fprintf(stderr, "D3D11_STAGE: HLSL shaders compiled\n");

    result = ID3D11Device_CreateVertexShader(
        device, ID3D10Blob_GetBufferPointer(vertex_bytecode),
        ID3D10Blob_GetBufferSize(vertex_bytecode), NULL, &vertex_shader
    );
    if (FAILED(result) || vertex_shader == NULL) {
        fail_hresult("ID3D11Device::CreateVertexShader", result);
        goto cleanup;
    }
    result = ID3D11Device_CreatePixelShader(
        device, ID3D10Blob_GetBufferPointer(pixel_bytecode),
        ID3D10Blob_GetBufferSize(pixel_bytecode), NULL, &pixel_shader
    );
    if (FAILED(result) || pixel_shader == NULL) {
        fail_hresult("ID3D11Device::CreatePixelShader", result);
        goto cleanup;
    }

    const D3D11_INPUT_ELEMENT_DESC input_element = {
        "POSITION", 0, DXGI_FORMAT_R32G32_FLOAT, 0, 0,
        D3D11_INPUT_PER_VERTEX_DATA, 0
    };
    result = ID3D11Device_CreateInputLayout(
        device, &input_element, 1,
        ID3D10Blob_GetBufferPointer(vertex_bytecode),
        ID3D10Blob_GetBufferSize(vertex_bytecode), &input_layout
    );
    if (FAILED(result) || input_layout == NULL) {
        fail_hresult("ID3D11Device::CreateInputLayout", result);
        goto cleanup;
    }

    D3D11_BUFFER_DESC vertex_description;
    ZeroMemory(&vertex_description, sizeof(vertex_description));
    vertex_description.ByteWidth = (UINT)sizeof(vertices);
    vertex_description.Usage = D3D11_USAGE_IMMUTABLE;
    vertex_description.BindFlags = D3D11_BIND_VERTEX_BUFFER;
    D3D11_SUBRESOURCE_DATA vertex_data;
    ZeroMemory(&vertex_data, sizeof(vertex_data));
    vertex_data.pSysMem = vertices;
    result = ID3D11Device_CreateBuffer(
        device, &vertex_description, &vertex_data, &vertex_buffer
    );
    if (FAILED(result) || vertex_buffer == NULL) {
        fail_hresult("ID3D11Device::CreateBuffer(vertex buffer)", result);
        goto cleanup;
    }

    D3D11_RASTERIZER_DESC raster_description;
    ZeroMemory(&raster_description, sizeof(raster_description));
    raster_description.FillMode = D3D11_FILL_SOLID;
    raster_description.CullMode = D3D11_CULL_NONE;
    raster_description.DepthClipEnable = TRUE;
    result = ID3D11Device_CreateRasterizerState(
        device, &raster_description, &rasterizer
    );
    if (FAILED(result) || rasterizer == NULL) {
        fail_hresult("ID3D11Device::CreateRasterizerState", result);
        goto cleanup;
    }
    fprintf(stderr, "D3D11_STAGE: shader pipeline resources created\n");

    const FLOAT clear_color[4] = {0.0f, 0.0f, 0.0f, 1.0f};
    ID3D11DeviceContext_ClearRenderTargetView(context, render_target, clear_color);
    ID3D11DeviceContext_OMSetRenderTargets(context, 1, &render_target, NULL);
    D3D11_VIEWPORT viewport;
    ZeroMemory(&viewport, sizeof(viewport));
    viewport.Width = 64.0f;
    viewport.Height = 64.0f;
    viewport.MinDepth = 0.0f;
    viewport.MaxDepth = 1.0f;
    ID3D11DeviceContext_RSSetViewports(context, 1, &viewport);
    ID3D11DeviceContext_RSSetState(context, rasterizer);
    ID3D11DeviceContext_IASetInputLayout(context, input_layout);
    const UINT vertex_stride = (UINT)sizeof(NEXAOS_VERTEX);
    const UINT vertex_offset = 0;
    ID3D11DeviceContext_IASetVertexBuffers(
        context, 0, 1, &vertex_buffer, &vertex_stride, &vertex_offset
    );
    ID3D11DeviceContext_IASetPrimitiveTopology(
        context, D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST
    );
    ID3D11DeviceContext_VSSetShader(context, vertex_shader, NULL, 0);
    ID3D11DeviceContext_PSSetShader(context, pixel_shader, NULL, 0);
    ID3D11DeviceContext_Draw(context, 3, 0);
    fprintf(stderr, "D3D11_STAGE: triangle draw submitted\n");

    D3D11_TEXTURE2D_DESC staging_description = target_description;
    staging_description.Usage = D3D11_USAGE_STAGING;
    staging_description.BindFlags = 0;
    staging_description.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    staging_description.MiscFlags = 0;
    result = ID3D11Device_CreateTexture2D(
        device, &staging_description, NULL, &staging
    );
    if (FAILED(result) || staging == NULL) {
        fail_hresult("ID3D11Device::CreateTexture2D(staging)", result);
        goto cleanup;
    }
    ID3D11DeviceContext_CopyResource(
        context, (ID3D11Resource *)staging, (ID3D11Resource *)target
    );
    ID3D11DeviceContext_Flush(context);
    result = ID3D11DeviceContext_Map(
        context, (ID3D11Resource *)staging, 0, D3D11_MAP_READ, 0, &mapped
    );
    if (FAILED(result)) {
        fail_hresult("ID3D11DeviceContext::Map(staging)", result);
        goto cleanup;
    }
    texture_mapped = TRUE;
    if (mapped.pData == NULL || mapped.RowPitch < (64U * 4U)) {
        fprintf(stderr, "D3D11 staging map returned an invalid buffer\n");
        goto cleanup;
    }

    const BYTE *pixel = (const BYTE *)mapped.pData
        + (32U * mapped.RowPitch) + (32U * 4U);
    const BYTE red = pixel[0], green = pixel[1], blue = pixel[2], alpha = pixel[3];
    const BOOL pixel_matches =
        red >= 62 && red <= 66 && green >= 126 && green <= 130
        && blue >= 189 && blue <= 193 && alpha >= 254;
    ID3D11DeviceContext_Unmap(context, (ID3D11Resource *)staging, 0);
    texture_mapped = FALSE;
    fprintf(stderr, "D3D11_STAGE: GPU readback completed\n");

    if (!pixel_matches) {
        fprintf(stderr,
                "D3D11 shader pixel mismatch: expected about (64,128,191,255), "
                "received (%u,%u,%u,%u)\n",
                (unsigned int)red, (unsigned int)green,
                (unsigned int)blue, (unsigned int)alpha);
        goto cleanup;
    }

    exit_code = 0;
cleanup:
    if (texture_mapped && context != NULL && staging != NULL) {
        ID3D11DeviceContext_Unmap(context, (ID3D11Resource *)staging, 0);
    }
    if (shader_errors != NULL) ID3D10Blob_Release(shader_errors);
    if (pixel_bytecode != NULL) ID3D10Blob_Release(pixel_bytecode);
    if (vertex_bytecode != NULL) ID3D10Blob_Release(vertex_bytecode);
    if (rasterizer != NULL) ID3D11RasterizerState_Release(rasterizer);
    if (vertex_buffer != NULL) ID3D11Buffer_Release(vertex_buffer);
    if (input_layout != NULL) ID3D11InputLayout_Release(input_layout);
    if (pixel_shader != NULL) ID3D11PixelShader_Release(pixel_shader);
    if (vertex_shader != NULL) ID3D11VertexShader_Release(vertex_shader);
    if (staging != NULL) ID3D11Texture2D_Release(staging);
    if (render_target != NULL) ID3D11RenderTargetView_Release(render_target);
    if (target != NULL) ID3D11Texture2D_Release(target);
    if (context != NULL) ID3D11DeviceContext_Release(context);
    if (device != NULL) ID3D11Device_Release(device);
    if (compiler_module != NULL) FreeLibrary(compiler_module);

    if (exit_code == 0 && !unavailable) {
        printf("%s (feature level 0x%04x; HLSL compile, triangle draw, off-screen readback)\n",
               D3D11_SUCCESS, (unsigned int)obtained_level);
        fflush(stdout);
    }
    return exit_code;
}

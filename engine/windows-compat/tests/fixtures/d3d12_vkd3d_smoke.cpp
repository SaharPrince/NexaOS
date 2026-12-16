#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <d3d12.h>
#include <dxgi.h>
#include <stdint.h>
#include <stdio.h>
#define SUCCESS_MARKER "NEXAOS_D3D12_VKD3D_OFFSCREEN_READBACK_OK"
#define UNAVAILABLE_MARKER "NEXAOS_D3D12_UNAVAILABLE"
template <typename T> static void release_com(T *&p) { if (p) { p->Release(); p = NULL; } }
static void fail(const char *name, HRESULT hr) { fprintf(stderr, "%s failed (HRESULT 0x%08lx)\n", name, (unsigned long)hr); }

int main(void) {
    HRESULT hr = E_FAIL;
    int exit_code = 1;
    BOOL unavailable = FALSE, mapped = FALSE, pixel_ok = FALSE;
    HANDLE event_handle = NULL;
    void *mapped_data = NULL;
    const uint8_t *pixel = NULL;
    ID3D12CommandList *lists[1] = {NULL};
    ID3D12Device *device = NULL;
    ID3D12CommandQueue *queue = NULL;
    ID3D12CommandAllocator *allocator = NULL;
    ID3D12GraphicsCommandList *list = NULL;
    ID3D12DescriptorHeap *rtv_heap = NULL;
    ID3D12Resource *target = NULL, *readback = NULL;
    ID3D12Fence *fence = NULL;
    D3D12_COMMAND_QUEUE_DESC queue_desc;
    D3D12_DESCRIPTOR_HEAP_DESC heap_desc;
    D3D12_HEAP_PROPERTIES default_heap, read_heap;
    D3D12_RESOURCE_DESC target_desc, read_desc;
    D3D12_CLEAR_VALUE clear;
    D3D12_CPU_DESCRIPTOR_HANDLE rtv;
    D3D12_RESOURCE_BARRIER barrier;
    D3D12_PLACED_SUBRESOURCE_FOOTPRINT footprint;
    D3D12_TEXTURE_COPY_LOCATION dst, src;
    D3D12_RANGE read_range;
    UINT rows = 0;
    UINT64 row_size = 0, total_bytes = 0, pixel_offset = 0;
    const FLOAT color[4] = {0.25f, 0.50f, 0.75f, 1.0f};
    const uint8_t expected[4] = {64, 128, 191, 255};
    uint8_t actual[4] = {0, 0, 0, 0};

    ZeroMemory(&queue_desc, sizeof(queue_desc));
    ZeroMemory(&heap_desc, sizeof(heap_desc));
    ZeroMemory(&default_heap, sizeof(default_heap));
    ZeroMemory(&read_heap, sizeof(read_heap));
    ZeroMemory(&target_desc, sizeof(target_desc));
    ZeroMemory(&read_desc, sizeof(read_desc));
    ZeroMemory(&clear, sizeof(clear));
    ZeroMemory(&rtv, sizeof(rtv));
    ZeroMemory(&barrier, sizeof(barrier));
    ZeroMemory(&footprint, sizeof(footprint));
    ZeroMemory(&dst, sizeof(dst));
    ZeroMemory(&src, sizeof(src));
    ZeroMemory(&read_range, sizeof(read_range));

    /* Exercise D3D12 queue/resource execution without a window or swap-chain. */
    hr = D3D12CreateDevice(NULL, D3D_FEATURE_LEVEL_11_0, IID_PPV_ARGS(&device));
    if (FAILED(hr) || !device) { if (hr == DXGI_ERROR_UNSUPPORTED) unavailable = TRUE; else fail("D3D12CreateDevice", hr); goto cleanup; }
    queue_desc.Type = D3D12_COMMAND_LIST_TYPE_DIRECT;
    hr = device->CreateCommandQueue(&queue_desc, IID_PPV_ARGS(&queue));
    if (FAILED(hr) || !queue) { fail("CreateCommandQueue", hr); goto cleanup; }
    hr = device->CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT, IID_PPV_ARGS(&allocator));
    if (FAILED(hr) || !allocator) { fail("CreateCommandAllocator", hr); goto cleanup; }
    hr = device->CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_DIRECT, allocator, NULL, IID_PPV_ARGS(&list));
    if (FAILED(hr) || !list) { fail("CreateCommandList", hr); goto cleanup; }

    heap_desc.Type = D3D12_DESCRIPTOR_HEAP_TYPE_RTV;
    heap_desc.NumDescriptors = 1;
    hr = device->CreateDescriptorHeap(&heap_desc, IID_PPV_ARGS(&rtv_heap));
    if (FAILED(hr) || !rtv_heap) { fail("CreateDescriptorHeap", hr); goto cleanup; }
    rtv = rtv_heap->GetCPUDescriptorHandleForHeapStart();

    default_heap.Type = D3D12_HEAP_TYPE_DEFAULT;
    default_heap.CreationNodeMask = 1;
    default_heap.VisibleNodeMask = 1;
    target_desc.Dimension = D3D12_RESOURCE_DIMENSION_TEXTURE2D;
    target_desc.Width = 64;
    target_desc.Height = 64;
    target_desc.DepthOrArraySize = 1;
    target_desc.MipLevels = 1;
    target_desc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    target_desc.SampleDesc.Count = 1;
    target_desc.Flags = D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET;
    clear.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    for (UINT i = 0; i < 4; ++i) clear.Color[i] = color[i];
    hr = device->CreateCommittedResource(&default_heap, D3D12_HEAP_FLAG_NONE,
        &target_desc, D3D12_RESOURCE_STATE_RENDER_TARGET, &clear, IID_PPV_ARGS(&target));
    if (FAILED(hr) || !target) { fail("CreateCommittedResource(target)", hr); goto cleanup; }

    device->CreateRenderTargetView(target, NULL, rtv);
    list->ClearRenderTargetView(rtv, color, 0, NULL);
    barrier.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
    barrier.Transition.pResource = target;
    barrier.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
    barrier.Transition.StateBefore = D3D12_RESOURCE_STATE_RENDER_TARGET;
    barrier.Transition.StateAfter = D3D12_RESOURCE_STATE_COPY_SOURCE;
    list->ResourceBarrier(1, &barrier);

    device->GetCopyableFootprints(&target_desc, 0, 1, 0, &footprint, &rows, &row_size, &total_bytes);
    if (rows < 64 || row_size < 256 || footprint.Footprint.RowPitch < 256 || !total_bytes) {
        fprintf(stderr, "Invalid D3D12 texture readback footprint\n"); goto cleanup;
    }
    read_heap.Type = D3D12_HEAP_TYPE_READBACK;
    read_heap.CreationNodeMask = 1;
    read_heap.VisibleNodeMask = 1;
    read_desc.Dimension = D3D12_RESOURCE_DIMENSION_BUFFER;
    read_desc.Width = total_bytes;
    read_desc.Height = 1;
    read_desc.DepthOrArraySize = 1;
    read_desc.MipLevels = 1;
    read_desc.SampleDesc.Count = 1;
    read_desc.Layout = D3D12_TEXTURE_LAYOUT_ROW_MAJOR;
    hr = device->CreateCommittedResource(&read_heap, D3D12_HEAP_FLAG_NONE,
        &read_desc, D3D12_RESOURCE_STATE_COPY_DEST, NULL, IID_PPV_ARGS(&readback));
    if (FAILED(hr) || !readback) { fail("CreateCommittedResource(readback)", hr); goto cleanup; }

    dst.pResource = readback;
    dst.Type = D3D12_TEXTURE_COPY_TYPE_PLACED_FOOTPRINT;
    dst.PlacedFootprint = footprint;
    src.pResource = target;
    src.Type = D3D12_TEXTURE_COPY_TYPE_SUBRESOURCE_INDEX;
    src.SubresourceIndex = 0;
    list->CopyTextureRegion(&dst, 0, 0, 0, &src, NULL);
    hr = list->Close();
    if (FAILED(hr)) { fail("CommandList::Close", hr); goto cleanup; }
    lists[0] = static_cast<ID3D12CommandList *>(list);
    queue->ExecuteCommandLists(1, lists);

    hr = device->CreateFence(0, D3D12_FENCE_FLAG_NONE, IID_PPV_ARGS(&fence));
    if (FAILED(hr) || !fence) { fail("CreateFence", hr); goto cleanup; }
    event_handle = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!event_handle) { fprintf(stderr, "CreateEventW failed (%lu)\n", GetLastError()); goto cleanup; }
    hr = queue->Signal(fence, 1);
    if (FAILED(hr)) { fail("CommandQueue::Signal", hr); goto cleanup; }
    hr = fence->SetEventOnCompletion(1, event_handle);
    if (FAILED(hr)) { fail("Fence::SetEventOnCompletion", hr); goto cleanup; }
    if (WaitForSingleObject(event_handle, 15000) != WAIT_OBJECT_0
        || fence->GetCompletedValue() < 1 || fence->GetCompletedValue() == UINT64_MAX) {
        fprintf(stderr, "D3D12 queue/fence synchronization failed or timed out\n"); goto cleanup;
    }

    read_range.Begin = 0;
    read_range.End = static_cast<SIZE_T>(total_bytes);
    hr = readback->Map(0, &read_range, &mapped_data);
    if (FAILED(hr) || !mapped_data) { fail("Readback::Map", hr); goto cleanup; }
    mapped = TRUE;
    pixel_offset = footprint.Offset + (32U * (UINT64)footprint.Footprint.RowPitch) + 128U;
    if (pixel_offset + 4U > total_bytes) { fprintf(stderr, "Readback offset outside buffer\n"); goto cleanup; }
    pixel = (const uint8_t *)mapped_data + pixel_offset;
    for (UINT i = 0; i < 4; ++i) actual[i] = pixel[i];
    pixel_ok = actual[0] >= expected[0]-1 && actual[0] <= expected[0]+1
        && actual[1] >= expected[1]-1 && actual[1] <= expected[1]+1
        && actual[2] >= expected[2]-1 && actual[2] <= expected[2]+1 && actual[3] >= 254;
    readback->Unmap(0, NULL);
    mapped = FALSE;
    if (!pixel_ok) {
        fprintf(stderr, "D3D12 pixel mismatch: expected (64,128,191,255), got (%u,%u,%u,%u)\n",
                actual[0], actual[1], actual[2], actual[3]); goto cleanup;
    }
    exit_code = 0;

cleanup:
    if (mapped && readback) readback->Unmap(0, NULL);
    if (event_handle) CloseHandle(event_handle);
    release_com(fence); release_com(readback); release_com(target); release_com(rtv_heap);
    release_com(list); release_com(allocator); release_com(queue); release_com(device);
    if (unavailable) {
        printf("%s (D3D12 device unavailable on this Vulkan adapter)\n", UNAVAILABLE_MARKER);
        fflush(stdout); return 0;
    }
    if (exit_code == 0) {
        printf("%s (clear, transition, queue submission, fence and pixel readback)\n", SUCCESS_MARKER);
        fflush(stdout);
    }
    return exit_code;
}

#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <stdio.h>
#include <string.h>

#define SUCCESS_MARKER "NEXAOS_WIN32_KERNEL_RUNTIME_OK"

static SRWLOCK g_srw_lock = SRWLOCK_INIT;
static CONDITION_VARIABLE g_condition = CONDITION_VARIABLE_INIT;
static volatile LONG g_condition_ready = 0;

static BOOL CALLBACK initialize_once(
    PINIT_ONCE once,
    PVOID parameter,
    PVOID *context
) {
    (void)once;
    InterlockedIncrement((volatile LONG *)parameter);
    *context = parameter;
    return TRUE;
}

static int test_virtual_memory_protection(void) {
    SYSTEM_INFO system_info;
    GetSystemInfo(&system_info);
    SIZE_T page_size = (SIZE_T)system_info.dwPageSize;
    if (page_size == 0 || page_size > 1024 * 1024) {
        fprintf(stderr, "GetSystemInfo returned an invalid page size\n");
        return 0;
    }

    BYTE *memory = (BYTE *)VirtualAlloc(
        NULL, page_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE
    );
    if (memory == NULL) {
        fprintf(stderr, "VirtualAlloc failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        return 0;
    }

    int ok = 0;
    for (SIZE_T index = 0; index < page_size; index += 97) {
        memory[index] = (BYTE)(index & 0xff);
    }

    MEMORY_BASIC_INFORMATION information;
    SIZE_T queried = VirtualQuery(memory, &information, sizeof(information));
    if (queried != sizeof(information)
        || information.State != MEM_COMMIT
        || information.Protect != PAGE_READWRITE
        || information.RegionSize < page_size) {
        fprintf(stderr, "VirtualQuery did not report the committed writable allocation\n");
        goto cleanup;
    }

    DWORD old_protection = 0;
    if (!VirtualProtect(memory, page_size, PAGE_READONLY, &old_protection)
        || old_protection != PAGE_READWRITE) {
        fprintf(stderr, "VirtualProtect(PAGE_READONLY) failed or returned wrong old protection\n");
        goto cleanup;
    }

    queried = VirtualQuery(memory, &information, sizeof(information));
    if (queried != sizeof(information) || information.Protect != PAGE_READONLY) {
        fprintf(stderr, "VirtualQuery did not observe PAGE_READONLY after protection change\n");
        goto cleanup;
    }

    if (!VirtualProtect(memory, page_size, PAGE_READWRITE, &old_protection)
        || old_protection != PAGE_READONLY) {
        fprintf(stderr, "VirtualProtect(PAGE_READWRITE) failed or returned wrong old protection\n");
        goto cleanup;
    }

    for (SIZE_T index = 0; index < page_size; index += 97) {
        if (memory[index] != (BYTE)(index & 0xff)) {
            fprintf(stderr, "VirtualProtect changed committed memory contents\n");
            goto cleanup;
        }
    }
    ok = 1;

cleanup:
    if (!VirtualFree(memory, 0, MEM_RELEASE)) {
        fprintf(stderr, "VirtualFree(MEM_RELEASE) failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        ok = 0;
    }
    return ok;
}

static int test_private_heap(void) {
    HANDLE heap = HeapCreate(0, 0, 0);
    if (heap == NULL) {
        fprintf(stderr, "HeapCreate failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        return 0;
    }

    int ok = 0;
    BYTE *block = (BYTE *)HeapAlloc(heap, HEAP_ZERO_MEMORY, 128);
    if (block == NULL) {
        fprintf(stderr, "HeapAlloc failed\n");
        goto cleanup;
    }
    for (SIZE_T index = 0; index < 128; ++index) {
        block[index] = (BYTE)(index ^ 0x5a);
    }
    SIZE_T original_size = HeapSize(heap, 0, block);
    if (original_size == (SIZE_T)-1 || original_size < 128) {
        fprintf(stderr, "HeapSize returned an invalid allocation size\n");
        HeapFree(heap, 0, block);
        goto cleanup;
    }

    BYTE *resized = (BYTE *)HeapReAlloc(heap, HEAP_ZERO_MEMORY, block, 256);
    if (resized == NULL) {
        fprintf(stderr, "HeapReAlloc failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        HeapFree(heap, 0, block);
        goto cleanup;
    }
    for (SIZE_T index = 0; index < 128; ++index) {
        if (resized[index] != (BYTE)(index ^ 0x5a)) {
            fprintf(stderr, "HeapReAlloc did not preserve the original bytes\n");
            HeapFree(heap, 0, resized);
            goto cleanup;
        }
    }
    SIZE_T resized_size = HeapSize(heap, 0, resized);
    if (resized_size == (SIZE_T)-1 || resized_size < 256) {
        fprintf(stderr, "HeapSize did not report the expanded allocation\n");
        HeapFree(heap, 0, resized);
        goto cleanup;
    }
    if (!HeapFree(heap, 0, resized)) {
        fprintf(stderr, "HeapFree failed\n");
        goto cleanup;
    }
    ok = 1;

cleanup:
    if (!HeapDestroy(heap)) {
        fprintf(stderr, "HeapDestroy failed\n");
        ok = 0;
    }
    return ok;
}

static DWORD WINAPI condition_worker(LPVOID parameter) {
    HANDLE ready_event = (HANDLE)parameter;
    AcquireSRWLockExclusive(&g_srw_lock);
    if (!SetEvent(ready_event)) {
        ReleaseSRWLockExclusive(&g_srw_lock);
        return 1;
    }

    BOOL awakened = TRUE;
    while (InterlockedCompareExchange(&g_condition_ready, 0, 0) == 0) {
        if (!SleepConditionVariableSRW(
            &g_condition, &g_srw_lock, 10000, 0
        )) {
            awakened = FALSE;
            break;
        }
    }
    ReleaseSRWLockExclusive(&g_srw_lock);
    return awakened ? 0 : 2;
}

static int test_srw_condition_variable(void) {
    g_condition_ready = 0;
    HANDLE ready_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (ready_event == NULL) {
        fprintf(stderr, "CreateEventW failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        return 0;
    }

    HANDLE worker = CreateThread(NULL, 0, condition_worker, ready_event, 0, NULL);
    if (worker == NULL) {
        CloseHandle(ready_event);
        fprintf(stderr, "CreateThread failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        return 0;
    }

    DWORD ready_result = WaitForSingleObject(ready_event, 5000);
    AcquireSRWLockExclusive(&g_srw_lock);
    InterlockedExchange(&g_condition_ready, 1);
    WakeConditionVariable(&g_condition);
    ReleaseSRWLockExclusive(&g_srw_lock);

    DWORD worker_result = WaitForSingleObject(worker, 12000);
    DWORD worker_exit = 1;
    BOOL got_exit = worker_result == WAIT_OBJECT_0
        && GetExitCodeThread(worker, &worker_exit);
    CloseHandle(worker);
    CloseHandle(ready_event);

    if (ready_result != WAIT_OBJECT_0 || !got_exit || worker_exit != 0) {
        fprintf(stderr,
                "SRW lock/condition-variable handoff failed (ready=%lu, wait=%lu, exit=%lu)\n",
                (unsigned long)ready_result,
                (unsigned long)worker_result,
                (unsigned long)worker_exit);
        return 0;
    }
    return 1;
}

static int test_init_once_and_interlocked(void) {
    INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    volatile LONG callback_count = 0;
    PVOID first_context = NULL;
    PVOID second_context = NULL;

    if (!InitOnceExecuteOnce(&once, initialize_once, (PVOID)&callback_count,
                             &first_context)
        || !InitOnceExecuteOnce(&once, initialize_once, (PVOID)&callback_count,
                                &second_context)) {
        fprintf(stderr, "InitOnceExecuteOnce failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        return 0;
    }
    if (first_context != (PVOID)&callback_count
        || second_context != first_context
        || InterlockedCompareExchange(&callback_count, 0, 0) != 1) {
        fprintf(stderr, "InitOnceExecuteOnce did not publish one stable context\n");
        return 0;
    }

    volatile LONG counter = 0;
    LONG first = InterlockedIncrement(&counter);
    LONG second = InterlockedIncrement(&counter);
    if (first != 1 || second != 2
        || InterlockedCompareExchange(&counter, 0, 0) != 2) {
        fprintf(stderr, "Interlocked operation results did not match\n");
        return 0;
    }
    MemoryBarrier();
    return 1;
}

int main(void) {
    if (!test_virtual_memory_protection()
        || !test_private_heap()
        || !test_srw_condition_variable()
        || !test_init_once_and_interlocked()) {
        return 1;
    }
    puts(SUCCESS_MARKER);
    fflush(stdout);
    return 0;
}

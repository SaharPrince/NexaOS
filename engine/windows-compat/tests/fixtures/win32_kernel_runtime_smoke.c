#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <stdio.h>
#include <string.h>

#define SUCCESS_MARKER "NEXAOS_WIN32_KERNEL_RUNTIME_OK"

static SRWLOCK g_srw_lock = SRWLOCK_INIT;

#define THREADPOOL_WORK_SUBMISSIONS 8

typedef struct {
    HANDLE event;
    volatile LONG callback_count;
} THREADPOOL_WORK_CONTEXT;

static VOID CALLBACK threadpool_work_callback(
    PTP_CALLBACK_INSTANCE instance,
    PVOID parameter,
    PTP_WORK work
) {
    (void)instance;
    (void)work;
    THREADPOOL_WORK_CONTEXT *context = (THREADPOOL_WORK_CONTEXT *)parameter;
    LONG completed = InterlockedIncrement(&context->callback_count);
    if (completed == THREADPOOL_WORK_SUBMISSIONS) {
        SetEvent(context->event);
    }
}

static VOID CALLBACK threadpool_timer_callback(
    PTP_CALLBACK_INSTANCE instance,
    PVOID parameter,
    PTP_TIMER timer
) {
    (void)instance;
    (void)timer;
    HANDLE event = (HANDLE)parameter;
    SetEvent(event);
}

static int test_threadpool_work_callbacks(void) {
    THREADPOOL_WORK_CONTEXT context;
    context.event = CreateEventW(NULL, TRUE, FALSE, NULL);
    context.callback_count = 0;
    if (context.event == NULL) {
        fprintf(stderr, "CreateEventW(threadpool work) failed (%lu)\n",
                (unsigned long)GetLastError());
        return 0;
    }

    PTP_WORK work = CreateThreadpoolWork(
        threadpool_work_callback, &context, NULL
    );
    if (work == NULL) {
        DWORD error = GetLastError();
        CloseHandle(context.event);
        fprintf(stderr, "CreateThreadpoolWork failed (%lu)\n",
                (unsigned long)error);
        return 0;
    }

    for (LONG index = 0; index < THREADPOOL_WORK_SUBMISSIONS; ++index) {
        SubmitThreadpoolWork(work);
    }

    DWORD wait_result = WaitForSingleObject(context.event, 10000);
    WaitForThreadpoolWorkCallbacks(work, wait_result != WAIT_OBJECT_0);
    LONG completed = InterlockedCompareExchange(
        &context.callback_count, 0, 0
    );
    CloseThreadpoolWork(work);
    CloseHandle(context.event);

    if (wait_result != WAIT_OBJECT_0
        || completed != THREADPOOL_WORK_SUBMISSIONS) {
        fprintf(stderr,
                "threadpool work callback count mismatch (wait=%lu, completed=%ld, expected=%d)\n",
                (unsigned long)wait_result,
                (long)completed,
                THREADPOOL_WORK_SUBMISSIONS);
        return 0;
    }
    return 1;
}

static int test_threadpool_timer_callback(void) {
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (event == NULL) {
        fprintf(stderr, "CreateEventW(threadpool timer) failed (%lu)\n",
                (unsigned long)GetLastError());
        return 0;
    }

    PTP_TIMER timer = CreateThreadpoolTimer(
        threadpool_timer_callback, event, NULL
    );
    if (timer == NULL) {
        DWORD error = GetLastError();
        CloseHandle(event);
        fprintf(stderr, "CreateThreadpoolTimer failed (%lu)\n",
                (unsigned long)error);
        return 0;
    }

    ULARGE_INTEGER due_time;
    due_time.QuadPart = (ULONGLONG)(-1500000LL);
    FILETIME due_filetime;
    due_filetime.dwLowDateTime = due_time.LowPart;
    due_filetime.dwHighDateTime = due_time.HighPart;
    SetThreadpoolTimer(timer, &due_filetime, 0, 0);

    DWORD wait_result = WaitForSingleObject(event, 10000);
    SetThreadpoolTimer(timer, NULL, 0, 0);
    WaitForThreadpoolTimerCallbacks(timer, TRUE);
    CloseThreadpoolTimer(timer);
    CloseHandle(event);

    if (wait_result != WAIT_OBJECT_0) {
        fprintf(stderr,
                "threadpool timer callback did not signal its event (wait=%lu, error=%lu)\n",
                (unsigned long)wait_result,
                (unsigned long)GetLastError());
        return 0;
    }
    return 1;
}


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

static int test_io_completion_port_overlapped_file_io(void) {
    static const char payload[] =
        "NexaOS overlapped file I/O completion-port round-trip";
    static const DWORD completion_key = (DWORD)0x4e5841u;
    static const ULONG_PTR posted_key = (ULONG_PTR)0x4e5842u;
    char directory[MAX_PATH] = {0};
    char path[MAX_PATH] = {0};
    char readback[sizeof(payload)] = {0};
    DWORD directory_length = GetTempPathA((DWORD)sizeof(directory), directory);
    if (directory_length == 0 || directory_length >= sizeof(directory)) {
        fprintf(stderr, "GetTempPathA failed for completion-port fixture\n");
        return 0;
    }
    if (GetTempFileNameA(directory, "nxa", 0, path) == 0) {
        fprintf(stderr, "GetTempFileNameA failed for completion-port fixture\n");
        return 0;
    }

    HANDLE file = CreateFileA(
        path,
        GENERIC_READ | GENERIC_WRITE,
        0,
        NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_OVERLAPPED,
        NULL
    );
    if (file == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        DeleteFileA(path);
        fprintf(stderr, "CreateFileA(FILE_FLAG_OVERLAPPED) failed (%lu)\n",
                (unsigned long)error);
        return 0;
    }

    HANDLE port = CreateIoCompletionPort(file, NULL, completion_key, 1);
    int ok = 0;
    if (port == NULL) {
        fprintf(stderr, "CreateIoCompletionPort(file) failed (%lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }

    OVERLAPPED write_operation;
    ZeroMemory(&write_operation, sizeof(write_operation));
    BOOL write_started = WriteFile(
        file, payload, (DWORD)sizeof(payload), NULL, &write_operation
    );
    if (!write_started && GetLastError() != ERROR_IO_PENDING) {
        fprintf(stderr, "overlapped WriteFile did not start (%lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }

    DWORD transferred = 0;
    ULONG_PTR returned_key = 0;
    LPOVERLAPPED completed_operation = NULL;
    if (!GetQueuedCompletionStatus(
            port, &transferred, &returned_key, &completed_operation, 5000
        )
        || transferred != (DWORD)sizeof(payload)
        || returned_key != (ULONG_PTR)completion_key
        || completed_operation != &write_operation) {
        fprintf(stderr,
                "write completion packet mismatch (bytes=%lu, key=%llu, operation=%p, error=%lu)\n",
                (unsigned long)transferred,
                (unsigned long long)returned_key,
                (void *)completed_operation,
                (unsigned long)GetLastError());
        goto cleanup;
    }

    OVERLAPPED read_operation;
    ZeroMemory(&read_operation, sizeof(read_operation));
    BOOL read_started = ReadFile(
        file, readback, (DWORD)sizeof(readback), NULL, &read_operation
    );
    if (!read_started && GetLastError() != ERROR_IO_PENDING) {
        fprintf(stderr, "overlapped ReadFile did not start (%lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }
    transferred = 0;
    returned_key = 0;
    completed_operation = NULL;
    if (!GetQueuedCompletionStatus(
            port, &transferred, &returned_key, &completed_operation, 5000
        )
        || transferred != (DWORD)sizeof(payload)
        || returned_key != (ULONG_PTR)completion_key
        || completed_operation != &read_operation
        || memcmp(readback, payload, sizeof(payload)) != 0) {
        fprintf(stderr,
                "read completion/data verification failed (bytes=%lu, key=%llu, operation=%p, error=%lu)\n",
                (unsigned long)transferred,
                (unsigned long long)returned_key,
                (void *)completed_operation,
                (unsigned long)GetLastError());
        goto cleanup;
    }

    OVERLAPPED posted_operation;
    ZeroMemory(&posted_operation, sizeof(posted_operation));
    if (!PostQueuedCompletionStatus(
            port, 17, posted_key, &posted_operation
        )) {
        fprintf(stderr, "PostQueuedCompletionStatus failed (%lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }
    transferred = 0;
    returned_key = 0;
    completed_operation = NULL;
    if (!GetQueuedCompletionStatus(
            port, &transferred, &returned_key, &completed_operation, 5000
        )
        || transferred != 17
        || returned_key != posted_key
        || completed_operation != &posted_operation) {
        fprintf(stderr, "manually posted completion packet mismatch (%lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }

    transferred = 1;
    returned_key = 1;
    completed_operation = (LPOVERLAPPED)(ULONG_PTR)1;
    SetLastError(ERROR_SUCCESS);
    BOOL unexpected_packet = GetQueuedCompletionStatus(
        port, &transferred, &returned_key, &completed_operation, 0
    );
    DWORD timeout_error = GetLastError();
    if (unexpected_packet
        || completed_operation != NULL
        || timeout_error != WAIT_TIMEOUT) {
        fprintf(stderr,
                "empty completion port did not report WAIT_TIMEOUT (error=%lu, operation=%p)\n",
                (unsigned long)timeout_error,
                (void *)completed_operation);
        goto cleanup;
    }

    ok = 1;

cleanup:
    if (port != NULL && !CloseHandle(port)) {
        fprintf(stderr, "CloseHandle(completion port) failed\n");
        ok = 0;
    }
    if (!CloseHandle(file)) {
        fprintf(stderr, "CloseHandle(overlapped file) failed\n");
        ok = 0;
    }
    if (!DeleteFileA(path)) {
        fprintf(stderr, "DeleteFileA(completion-port fixture) failed (%lu)\n",
                (unsigned long)GetLastError());
        ok = 0;
    }
    return ok;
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
        || !test_io_completion_port_overlapped_file_io()
        || !test_threadpool_work_callbacks()
        || !test_threadpool_timer_callback()
        || !test_init_once_and_interlocked()) {
        return 1;
    }
    puts(SUCCESS_MARKER);
    fflush(stdout);
    return 0;
}

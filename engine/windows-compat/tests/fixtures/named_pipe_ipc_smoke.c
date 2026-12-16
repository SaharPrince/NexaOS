#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <stdio.h>
#include <wchar.h>
#include <string.h>

#define PIPE_SUCCESS_MARKER "NEXAOS_NAMED_PIPE_IPC_OK"

static const char client_payload[] = "NexaOS named-pipe client-to-server payload";
static const char server_payload[] = "NexaOS named-pipe server-to-client response";

typedef struct pipe_server_context {
    HANDLE pipe;
    DWORD error;
    BOOL completed;
} pipe_server_context;

static DWORD WINAPI named_pipe_server(LPVOID parameter) {
    pipe_server_context *context = (pipe_server_context *)parameter;
    BOOL connected = ConnectNamedPipe(context->pipe, NULL);
    if (!connected && GetLastError() == ERROR_PIPE_CONNECTED) {
        connected = TRUE;
    }
    if (!connected) {
        context->error = GetLastError();
        return 1;
    }

    char request[sizeof(client_payload)] = {0};
    DWORD received = 0;
    if (!ReadFile(
            context->pipe, request, (DWORD)sizeof(request), &received, NULL
        )) {
        context->error = GetLastError();
        return 1;
    }
    if (received != (DWORD)sizeof(client_payload)
        || memcmp(request, client_payload, sizeof(client_payload)) != 0) {
        context->error = ERROR_INVALID_DATA;
        return 1;
    }

    DWORD written = 0;
    if (!WriteFile(
            context->pipe, server_payload, (DWORD)sizeof(server_payload),
            &written, NULL
        )) {
        context->error = GetLastError();
        return 1;
    }
    if (written != (DWORD)sizeof(server_payload)) {
        context->error = ERROR_WRITE_FAULT;
        return 1;
    }

    context->completed = TRUE;
    return 0;
}

static int fail_win32(const char *operation) {
    fprintf(stderr, "%s failed (Win32 error %lu)\n",
            operation, (unsigned long)GetLastError());
    return 1;
}

int main(void) {
    WCHAR pipe_name[128] = {0};
    int name_length = swprintf(
        pipe_name,
        sizeof(pipe_name) / sizeof(pipe_name[0]),
        L"\\\\.\\pipe\\NexaOSCompatSmoke_%lu_%lu",
        (unsigned long)GetCurrentProcessId(),
        (unsigned long)GetTickCount()
    );
    if (name_length <= 0
        || (size_t)name_length >= sizeof(pipe_name) / sizeof(pipe_name[0])) {
        fprintf(stderr, "Could not construct a bounded local named-pipe name\n");
        return 1;
    }

    HANDLE server_pipe = CreateNamedPipeW(
        pipe_name,
        PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
        1,
        4096,
        4096,
        5000,
        NULL
    );
    if (server_pipe == INVALID_HANDLE_VALUE) {
        return fail_win32("CreateNamedPipeW");
    }

    DWORD pipe_flags = 0;
    DWORD output_buffer_size = 0;
    DWORD input_buffer_size = 0;
    DWORD maximum_instances = 0;
    if (!GetNamedPipeInfo(
            server_pipe, &pipe_flags, &output_buffer_size,
            &input_buffer_size, &maximum_instances
        )) {
        CloseHandle(server_pipe);
        return fail_win32("GetNamedPipeInfo(server)");
    }
    if ((pipe_flags & PIPE_TYPE_MESSAGE) != 0
        || output_buffer_size == 0
        || input_buffer_size == 0
        || maximum_instances == 0) {
        CloseHandle(server_pipe);
        fprintf(stderr, "Named-pipe server returned invalid mode or buffer information\n");
        return 1;
    }

    pipe_server_context context;
    context.pipe = server_pipe;
    context.error = ERROR_SUCCESS;
    context.completed = FALSE;
    HANDLE server_thread = CreateThread(
        NULL, 0, named_pipe_server, &context, 0, NULL
    );
    if (server_thread == NULL) {
        CloseHandle(server_pipe);
        return fail_win32("CreateThread(named-pipe server)");
    }

    HANDLE client_pipe = CreateFileW(
        pipe_name,
        GENERIC_READ | GENERIC_WRITE,
        0,
        NULL,
        OPEN_EXISTING,
        0,
        NULL
    );
    if (client_pipe == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        CancelSynchronousIo(server_thread);
        WaitForSingleObject(server_thread, 5000);
        CloseHandle(server_thread);
        DisconnectNamedPipe(server_pipe);
        CloseHandle(server_pipe);
        SetLastError(error);
        return fail_win32("CreateFileW(named-pipe client)");
    }

    DWORD read_mode = PIPE_READMODE_BYTE;
    if (!SetNamedPipeHandleState(client_pipe, &read_mode, NULL, NULL)) {
        DWORD error = GetLastError();
        CancelSynchronousIo(server_thread);
        WaitForSingleObject(server_thread, 5000);
        CloseHandle(client_pipe);
        CloseHandle(server_thread);
        DisconnectNamedPipe(server_pipe);
        CloseHandle(server_pipe);
        SetLastError(error);
        return fail_win32("SetNamedPipeHandleState(client)");
    }

    DWORD observed_mode = 0;
    if (!GetNamedPipeHandleStateW(
            client_pipe, &observed_mode, NULL, NULL, NULL, NULL, 0
        )) {
        DWORD error = GetLastError();
        CancelSynchronousIo(server_thread);
        WaitForSingleObject(server_thread, 5000);
        CloseHandle(client_pipe);
        CloseHandle(server_thread);
        DisconnectNamedPipe(server_pipe);
        CloseHandle(server_pipe);
        SetLastError(error);
        return fail_win32("GetNamedPipeHandleStateW(client)");
    }
    if ((observed_mode & PIPE_READMODE_MESSAGE) != 0) {
        CancelSynchronousIo(server_thread);
        WaitForSingleObject(server_thread, 5000);
        CloseHandle(client_pipe);
        CloseHandle(server_thread);
        DisconnectNamedPipe(server_pipe);
        CloseHandle(server_pipe);
        fprintf(stderr, "Named-pipe client did not retain byte-read mode\n");
        return 1;
    }

    DWORD written = 0;
    if (!WriteFile(
            client_pipe, client_payload, (DWORD)sizeof(client_payload),
            &written, NULL
        ) || written != (DWORD)sizeof(client_payload)) {
        DWORD error = GetLastError();
        CancelSynchronousIo(server_thread);
        WaitForSingleObject(server_thread, 5000);
        CloseHandle(client_pipe);
        CloseHandle(server_thread);
        DisconnectNamedPipe(server_pipe);
        CloseHandle(server_pipe);
        SetLastError(error);
        return fail_win32("WriteFile(named-pipe client)");
    }

    char response[sizeof(server_payload)] = {0};
    DWORD received = 0;
    if (!ReadFile(
            client_pipe, response, (DWORD)sizeof(response), &received, NULL
        )) {
        DWORD error = GetLastError();
        CancelSynchronousIo(server_thread);
        WaitForSingleObject(server_thread, 5000);
        CloseHandle(client_pipe);
        CloseHandle(server_thread);
        DisconnectNamedPipe(server_pipe);
        CloseHandle(server_pipe);
        SetLastError(error);
        return fail_win32("ReadFile(named-pipe client)");
    }
    if (received != (DWORD)sizeof(server_payload)
        || memcmp(response, server_payload, sizeof(server_payload)) != 0) {
        WaitForSingleObject(server_thread, 5000);
        CloseHandle(client_pipe);
        CloseHandle(server_thread);
        DisconnectNamedPipe(server_pipe);
        CloseHandle(server_pipe);
        fprintf(stderr, "Named-pipe client received an unexpected response\n");
        return 1;
    }

    DWORD thread_wait = WaitForSingleObject(server_thread, 5000);
    DWORD thread_exit = 1;
    BOOL has_exit = thread_wait == WAIT_OBJECT_0
        && GetExitCodeThread(server_thread, &thread_exit);
    DWORD server_error = context.error;
    BOOL server_completed = context.completed;

    CloseHandle(client_pipe);
    CloseHandle(server_thread);
    BOOL disconnected = DisconnectNamedPipe(server_pipe);
    CloseHandle(server_pipe);

    if (!has_exit || thread_exit != 0 || server_error != ERROR_SUCCESS
        || !server_completed || !disconnected) {
        fprintf(stderr,
            "Named-pipe server completion failed (wait=%lu exit=%lu error=%lu completed=%u disconnected=%u)\n",
            (unsigned long)thread_wait,
            (unsigned long)thread_exit,
            (unsigned long)server_error,
            (unsigned int)server_completed,
            (unsigned int)disconnected
        );
        return 1;
    }

    puts(PIPE_SUCCESS_MARKER);
    fflush(stdout);
    return 0;
}

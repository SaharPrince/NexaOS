#define WIN32_LEAN_AND_MEAN
#include <windows.h>

int WINAPI WinMain(HINSTANCE instance, HINSTANCE previous, LPSTR command_line, int show_command)
{
    char result_path[MAX_PATH];
    DWORD path_length;
    HANDLE result_file;
    static const char marker[] = "NEXAOS_WINE_COMPAT_OK\n";
    DWORD bytes_written = 0;
    BOOL write_ok;
    BOOL flush_ok;
    BOOL close_ok;

    (void)instance;
    (void)previous;
    (void)command_line;
    (void)show_command;

    path_length = GetEnvironmentVariableA("NEXAOS_RESULT_FILE", result_path, MAX_PATH);
    if (path_length == 0 || path_length >= MAX_PATH) {
        ExitProcess(10);
    }

    result_file = CreateFileA(
        result_path,
        GENERIC_WRITE,
        0,
        NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (result_file == INVALID_HANDLE_VALUE) {
        ExitProcess(11);
    }

    write_ok = WriteFile(
        result_file,
        marker,
        (DWORD)(sizeof(marker) - 1),
        &bytes_written,
        NULL
    );
    flush_ok = write_ok && bytes_written == (DWORD)(sizeof(marker) - 1)
        && FlushFileBuffers(result_file);
    close_ok = CloseHandle(result_file);

    ExitProcess(flush_ok && close_ok ? 0 : 12);
    return 0;
}

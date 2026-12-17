#include <windows.h>

#include <stdio.h>
#include <stdlib.h>

#ifndef NEXAOS_APP_PROFILE
#error "NEXAOS_APP_PROFILE must select one fixed test profile"
#endif

#define HELPER_PATH "C:\\NexaOSCompat\\real-apps\\real-app-window-smoke-x64.exe"

#if NEXAOS_APP_PROFILE == 1
#define PROFILE_NAME "vscode"
#define TARGET_PATH "C:\\NexaOSCompat\\real-apps\\vscode-stable-x64\\Code.exe"
#define DOCUMENT_PATH "C:\\NexaOSCompat\\vscode-smoke.txt"
#define TARGET_ARGUMENTS "--disable-gpu --no-sandbox --disable-extensions --enable-logging=file --log-file=C:\\NexaOSCompat\\electron-debug.log --v=1 --user-data-dir=C:\\NexaOSCompat\\vscode-profile --extensions-dir=C:\\NexaOSCompat\\vscode-extensions --new-window"
#define HELPER_TIMEOUT_MS 360000UL
#elif NEXAOS_APP_PROFILE == 2
#define PROFILE_NAME "notepadpp"
#define TARGET_PATH "C:\\NexaOSCompat\\real-apps\\notepadpp-x64\\Notepad++.exe"
#define DOCUMENT_PATH "C:\\NexaOSCompat\\NexaOS-Compatibility-Smoke.txt"
#define TARGET_ARGUMENTS "-multiInst -nosession"
#define HELPER_TIMEOUT_MS 120000UL
#elif NEXAOS_APP_PROFILE == 3
#define PROFILE_NAME "openttd"
#define TARGET_PATH "C:\\NexaOSCompat\\real-apps\\openttd-x64\\openttd.exe"
#define DOCUMENT_PATH "C:\\NexaOSCompat\\OpenTTD-window-smoke"
#define TARGET_ARGUMENTS "-I OpenGFX -g -v win32 -s null -m null -x"
#define HELPER_TIMEOUT_MS 180000UL
#else
#error "Unsupported fixed NexaOS application test profile"
#endif

int main(void) {
    char command_line[8192];
    STARTUPINFOA startup;
    PROCESS_INFORMATION process;
    HANDLE standard_input;
    HANDLE standard_output;
    HANDLE standard_error;
    DWORD wait_result = WAIT_FAILED;
    DWORD exit_code = 1;
    int command_length;

    command_length = snprintf(
        command_line,
        sizeof(command_line),
        "\"%s\" \"%s\" \"%s\" \"%s\"",
        HELPER_PATH,
        TARGET_PATH,
        DOCUMENT_PATH,
        TARGET_ARGUMENTS
    );
    if (command_length < 0 || (size_t)command_length >= sizeof(command_line)) {
        fprintf(stderr, "NEXAOS_UMU_RUNNER_DRIVER_FAIL profile=%s reason=command_line_overflow\n", PROFILE_NAME);
        return 2;
    }

    standard_input = GetStdHandle(STD_INPUT_HANDLE);
    standard_output = GetStdHandle(STD_OUTPUT_HANDLE);
    standard_error = GetStdHandle(STD_ERROR_HANDLE);
    if (standard_input == NULL || standard_input == INVALID_HANDLE_VALUE ||
        standard_output == NULL || standard_output == INVALID_HANDLE_VALUE ||
        standard_error == NULL || standard_error == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "NEXAOS_UMU_RUNNER_DRIVER_FAIL profile=%s reason=standard_handles_unavailable error=%lu\n",
                PROFILE_NAME, (unsigned long)GetLastError());
        return 2;
    }

    ZeroMemory(&startup, sizeof(startup));
    ZeroMemory(&process, sizeof(process));
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = standard_input;
    startup.hStdOutput = standard_output;
    startup.hStdError = standard_error;

    if (!CreateProcessA(
            HELPER_PATH,
            command_line,
            NULL,
            NULL,
            TRUE,
            0,
            NULL,
            NULL,
            &startup,
            &process)) {
        fprintf(stderr, "NEXAOS_UMU_RUNNER_DRIVER_FAIL profile=%s reason=create_process error=%lu\n",
                PROFILE_NAME, (unsigned long)GetLastError());
        return 1;
    }

    wait_result = WaitForSingleObject(process.hProcess, HELPER_TIMEOUT_MS);
    if (wait_result != WAIT_OBJECT_0) {
        fprintf(stderr, "NEXAOS_UMU_RUNNER_DRIVER_FAIL profile=%s reason=helper_timeout wait=%lu error=%lu\n",
                PROFILE_NAME, (unsigned long)wait_result, (unsigned long)GetLastError());
        TerminateProcess(process.hProcess, 1);
        (void)WaitForSingleObject(process.hProcess, 5000);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        return 1;
    }

    if (!GetExitCodeProcess(process.hProcess, &exit_code)) {
        fprintf(stderr, "NEXAOS_UMU_RUNNER_DRIVER_FAIL profile=%s reason=exit_code_unavailable error=%lu\n",
                PROFILE_NAME, (unsigned long)GetLastError());
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        return 1;
    }

    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    if (exit_code != 0) {
        fprintf(stderr, "NEXAOS_UMU_RUNNER_DRIVER_FAIL profile=%s helper_exit=%lu\n",
                PROFILE_NAME, (unsigned long)exit_code);
        return exit_code <= 255UL ? (int)exit_code : 1;
    }

    fprintf(stderr, "NEXAOS_UMU_RUNNER_DRIVER_OK profile=%s\n", PROFILE_NAME);
    return 0;
}

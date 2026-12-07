#define _WIN32_WINNT 0x0601
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#define SUCCESS_MARKER "NEXAOS_JOB_OBJECT_SEMANTICS_OK"
#define CHILD_ARGUMENT "--job-child"
#define CHILD_WAIT_MS 5000

static int fail_win32(const char *operation, DWORD error)
{
    fprintf(stderr, "%s failed (Win32 error %lu)\n",
            operation, (unsigned long)error);
    return 0;
}

static void cleanup_process(HANDLE job, PROCESS_INFORMATION *process)
{
    if (job != NULL && job != INVALID_HANDLE_VALUE) {
        CloseHandle(job);
    }
    if (process->hProcess != NULL) {
        if (WaitForSingleObject(process->hProcess, 0) == WAIT_TIMEOUT) {
            TerminateProcess(process->hProcess, ERROR_PROCESS_ABORTED);
            WaitForSingleObject(process->hProcess, 2000);
        }
    }
    if (process->hThread != NULL) {
        CloseHandle(process->hThread);
        process->hThread = NULL;
    }
    if (process->hProcess != NULL) {
        CloseHandle(process->hProcess);
        process->hProcess = NULL;
    }
}

static int test_job_object_membership_and_lifetime(void)
{
    HANDLE job = CreateJobObjectW(NULL, NULL);
    if (job == NULL) {
        return fail_win32("CreateJobObjectW", GetLastError());
    }

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION requested_limits;
    ZeroMemory(&requested_limits, sizeof(requested_limits));
    requested_limits.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

    if (!SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &requested_limits,
            (DWORD)sizeof(requested_limits))) {
        DWORD error = GetLastError();
        cleanup_process(job, &(PROCESS_INFORMATION){0});
        return fail_win32("SetInformationJobObject(extended limits)", error);
    }

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION actual_limits;
    ZeroMemory(&actual_limits, sizeof(actual_limits));
    if (!QueryInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &actual_limits,
            (DWORD)sizeof(actual_limits),
            NULL)
        || (actual_limits.BasicLimitInformation.LimitFlags
            & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) == 0) {
        DWORD error = GetLastError();
        cleanup_process(job, &(PROCESS_INFORMATION){0});
        return fail_win32("QueryInformationJobObject(verify limits)", error);
    }

    WCHAR image[MAX_PATH];
    DWORD image_length = GetModuleFileNameW(NULL, image, MAX_PATH);
    if (image_length == 0 || image_length >= MAX_PATH) {
        DWORD error = GetLastError();
        cleanup_process(job, &(PROCESS_INFORMATION){0});
        return fail_win32("GetModuleFileNameW", error);
    }

    WCHAR command_line[MAX_PATH + 64];
    int command_length = swprintf(
        command_line,
        sizeof(command_line) / sizeof(command_line[0]),
        L"\"%ls\" %hs",
        image,
        CHILD_ARGUMENT
    );
    if (command_length < 0
        || (size_t)command_length >= sizeof(command_line) / sizeof(command_line[0])) {
        cleanup_process(job, &(PROCESS_INFORMATION){0});
        fprintf(stderr, "Job Object child command line exceeded its bound\n");
        return 0;
    }

    STARTUPINFOW startup;
    PROCESS_INFORMATION process;
    ZeroMemory(&startup, sizeof(startup));
    ZeroMemory(&process, sizeof(process));
    startup.cb = sizeof(startup);

    if (!CreateProcessW(
            image,
            command_line,
            NULL,
            NULL,
            FALSE,
            CREATE_SUSPENDED | CREATE_NO_WINDOW,
            NULL,
            NULL,
            &startup,
            &process)) {
        DWORD error = GetLastError();
        cleanup_process(job, &process);
        return fail_win32("CreateProcessW(CREATE_SUSPENDED)", error);
    }

    if (!AssignProcessToJobObject(job, process.hProcess)) {
        DWORD error = GetLastError();
        cleanup_process(job, &process);
        return fail_win32("AssignProcessToJobObject", error);
    }

    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting;
    ZeroMemory(&accounting, sizeof(accounting));
    if (!QueryInformationJobObject(
            job,
            JobObjectBasicAccountingInformation,
            &accounting,
            (DWORD)sizeof(accounting),
            NULL)
        || accounting.ActiveProcesses != 1
        || accounting.TotalProcesses < 1) {
        DWORD error = GetLastError();
        cleanup_process(job, &process);
        return fail_win32("QueryInformationJobObject(accounting)", error);
    }

    if (ResumeThread(process.hThread) == (DWORD)-1) {
        DWORD error = GetLastError();
        cleanup_process(job, &process);
        return fail_win32("ResumeThread(job child)", error);
    }

    if (!CloseHandle(job)) {
        DWORD error = GetLastError();
        cleanup_process(job, &process);
        return fail_win32("CloseHandle(job)", error);
    }
    job = NULL;

    DWORD wait_result = WaitForSingleObject(process.hProcess, CHILD_WAIT_MS);
    if (wait_result != WAIT_OBJECT_0) {
        fprintf(stderr,
                "Closing the last Job Object handle did not terminate its child "
                "(wait result %lu)\n",
                (unsigned long)wait_result);
        cleanup_process(NULL, &process);
        return 0;
    }

    DWORD child_exit_code = STILL_ACTIVE;
    if (!GetExitCodeProcess(process.hProcess, &child_exit_code)
        || child_exit_code == STILL_ACTIVE) {
        DWORD error = GetLastError();
        cleanup_process(NULL, &process);
        return fail_win32("GetExitCodeProcess(job child)", error);
    }

    cleanup_process(NULL, &process);
    return 1;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], CHILD_ARGUMENT) == 0) {
        Sleep(INFINITE);
        return 99;
    }

    if (!test_job_object_membership_and_lifetime()) {
        return 1;
    }

    puts(SUCCESS_MARKER);
    fflush(stdout);
    return 0;
}

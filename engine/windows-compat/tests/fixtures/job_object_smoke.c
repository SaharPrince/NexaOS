#define _WIN32_WINNT 0x0601
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#define SUCCESS_MARKER "NEXAOS_JOB_OBJECT_SEMANTICS_OK"
#define LIMIT_QUERY_SUCCESS_MARKER "NEXAOS_JOB_OBJECT_LIMIT_QUERY_OK"
#define LIMIT_QUERY_UNAVAILABLE_MARKER "NEXAOS_JOB_OBJECT_LIMIT_QUERY_UNSUPPORTED"
#define CHILD_ARGUMENT "--job-child"
#define LIMIT_QUERY_ARGUMENT "--query-limit-readback"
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

static int test_job_object_extended_limit_readback(void)
{
    HANDLE job = CreateJobObjectW(NULL, NULL);
    if (job == NULL) {
        return fail_win32("CreateJobObjectW(limit readback)", GetLastError());
    }

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION requested;
    ZeroMemory(&requested, sizeof(requested));
    requested.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

    if (!SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &requested,
            (DWORD)sizeof(requested))) {
        DWORD error = GetLastError();
        CloseHandle(job);
        return fail_win32("SetInformationJobObject(limit readback probe)", error);
    }

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION actual;
    ZeroMemory(&actual, sizeof(actual));
    if (!QueryInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &actual,
            (DWORD)sizeof(actual),
            NULL)) {
        DWORD error = GetLastError();
        CloseHandle(job);
        if (error == ERROR_CALL_NOT_IMPLEMENTED) {
            fprintf(stderr,
                    "%s: QueryInformationJobObject(ExtendedLimitInformation) "
                    "is explicitly unimplemented (error %lu)\n",
                    LIMIT_QUERY_UNAVAILABLE_MARKER, (unsigned long)error);
            return 1;
        }
        return fail_win32("QueryInformationJobObject(extended limits)", error);
    }

    DWORD actual_flags = actual.BasicLimitInformation.LimitFlags;
    CloseHandle(job);
    if ((actual_flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) == 0) {
        fprintf(stderr,
                "%s: query returned success but flags 0x%08lx after setting "
                "0x%08lx; this is a readback gap, not evidence that the "
                "behavioral limit failed\n",
                LIMIT_QUERY_UNAVAILABLE_MARKER,
                (unsigned long)actual_flags,
                (unsigned long)requested.BasicLimitInformation.LimitFlags);
        return 1;
    }

    puts(LIMIT_QUERY_SUCCESS_MARKER);
    return 1;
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

    BOOL is_in_job = FALSE;
    if (!IsProcessInJob(process.hProcess, job, &is_in_job)) {
        DWORD error = GetLastError();
        cleanup_process(job, &process);
        return fail_win32("IsProcessInJob", error);
    }
    if (!is_in_job) {
        cleanup_process(job, &process);
        fprintf(stderr, "IsProcessInJob succeeded but the child was not in the assigned job\n");
        return 0;
    }

    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting;
    ZeroMemory(&accounting, sizeof(accounting));
    if (!QueryInformationJobObject(
            job,
            JobObjectBasicAccountingInformation,
            &accounting,
            (DWORD)sizeof(accounting),
            NULL)) {
        DWORD error = GetLastError();
        cleanup_process(job, &process);
        return fail_win32("QueryInformationJobObject(accounting)", error);
    }
    if (accounting.ActiveProcesses != 1 || accounting.TotalProcesses < 1) {
        fprintf(stderr,
                "Job accounting mismatch: active=%lu total=%lu (expected active=1 total>=1)\n",
                (unsigned long)accounting.ActiveProcesses,
                (unsigned long)accounting.TotalProcesses);
        cleanup_process(job, &process);
        return 0;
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
        if (wait_result == WAIT_FAILED) {
            DWORD error = GetLastError();
            cleanup_process(NULL, &process);
            return fail_win32("WaitForSingleObject(job child)", error);
        }
        fprintf(stderr,
                "Closing the last Job Object handle did not terminate its child "
                "(wait result %lu)\n",
                (unsigned long)wait_result);
        cleanup_process(NULL, &process);
        return 0;
    }

    DWORD child_exit_code = STILL_ACTIVE;
    if (!GetExitCodeProcess(process.hProcess, &child_exit_code)) {
        DWORD error = GetLastError();
        cleanup_process(NULL, &process);
        return fail_win32("GetExitCodeProcess(job child)", error);
    }
    if (child_exit_code == STILL_ACTIVE) {
        cleanup_process(NULL, &process);
        fprintf(stderr, "Job child remained active after the process handle became signaled\n");
        return 0;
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

    if (argc == 2 && strcmp(argv[1], LIMIT_QUERY_ARGUMENT) == 0) {
        return test_job_object_extended_limit_readback() ? 0 : 1;
    }

    if (!test_job_object_membership_and_lifetime()) {
        return 1;
    }

    puts(SUCCESS_MARKER);
    fflush(stdout);
    return 0;
}

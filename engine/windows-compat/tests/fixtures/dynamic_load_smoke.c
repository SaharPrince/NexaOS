#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>

typedef unsigned int (__cdecl *nexaos_probe_function)(void);

int main(void)
{
    HMODULE module = LoadLibraryW(L"nexaos-dynamic-probe.dll");
    if (module == NULL) {
        fprintf(stderr, "LoadLibraryW failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        return 10;
    }

    FARPROC entry = GetProcAddress(module, "NexaOSRuntimeProbe");
    if (entry == NULL) {
        DWORD error = GetLastError();
        FreeLibrary(module);
        fprintf(stderr, "GetProcAddress failed (Win32 error %lu)\n",
                (unsigned long)error);
        return 11;
    }

    nexaos_probe_function probe = (nexaos_probe_function)entry;
    unsigned int value = probe();
    if (!FreeLibrary(module)) {
        fprintf(stderr, "FreeLibrary failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        return 12;
    }
    if (value != 0x4e584150u) {
        fprintf(stderr, "The dynamically loaded DLL returned an invalid value\n");
        return 13;
    }

    puts("NEXAOS_DYNAMIC_LOAD_PROBE_OK");
    fflush(stdout);
    return 0;
}

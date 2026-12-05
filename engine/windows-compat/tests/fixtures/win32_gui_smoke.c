#include <windows.h>
#include <stdio.h>

#define GUI_SUCCESS_MARKER "NEXAOS_WIN32_GUI_OK"
#define WINDOW_CLASS_NAME "NexaOSCompatibilityWindow"

static LRESULT CALLBACK compatibility_window_proc(
    HWND window, UINT message, WPARAM wparam, LPARAM lparam
) {
    switch (message) {
    case WM_CLOSE:
        DestroyWindow(window);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        return DefWindowProcA(window, message, wparam, lparam);
    }
}

int main(void) {
    HINSTANCE instance = GetModuleHandleA(NULL);
    WNDCLASSEXA window_class = {0};
    window_class.cbSize = sizeof(window_class);
    window_class.lpfnWndProc = compatibility_window_proc;
    window_class.hInstance = instance;
    window_class.lpszClassName = WINDOW_CLASS_NAME;

    if (RegisterClassExA(&window_class) == 0) {
        fprintf(stderr, "RegisterClassExA failed (%lu)\n",
                (unsigned long)GetLastError());
        return 1;
    }

    HWND window = CreateWindowExA(
        0, WINDOW_CLASS_NAME, "NexaOS compatibility fixture",
        WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT,
        480, 240, NULL, NULL, instance, NULL
    );
    if (window == NULL) {
        fprintf(stderr, "CreateWindowExA failed (%lu)\n",
                (unsigned long)GetLastError());
        return 1;
    }

    ShowWindow(window, SW_SHOW);
    UpdateWindow(window);
    if (!IsWindow(window) || !IsWindowVisible(window)) {
        fprintf(stderr, "Win32 window did not become visible\n");
        DestroyWindow(window);
        return 1;
    }

    if (!PostMessageA(window, WM_CLOSE, 0, 0)) {
        fprintf(stderr, "PostMessageA(WM_CLOSE) failed (%lu)\n",
                (unsigned long)GetLastError());
        DestroyWindow(window);
        return 1;
    }

    MSG message;
    int result;
    while ((result = GetMessageA(&message, NULL, 0, 0)) > 0) {
        TranslateMessage(&message);
        DispatchMessageA(&message);
    }
    if (result == -1 || IsWindow(window)) {
        fprintf(stderr, "Win32 window message-loop shutdown failed\n");
        return 1;
    }

    puts(GUI_SUCCESS_MARKER);
    fflush(stdout);
    return 0;
}

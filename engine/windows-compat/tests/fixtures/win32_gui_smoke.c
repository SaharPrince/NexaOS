#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <string.h>

#define GUI_SUCCESS_MARKER "NEXAOS_WIN32_GUI_CONTROLS_OK"
#define WINDOW_CLASS_NAME "NexaOSCompatibilityWindow"
#define EDIT_CONTROL_ID 1001
#define BUTTON_CONTROL_ID 1002
#define LIST_CONTROL_ID 1003

static LONG button_click_count = 0;

static LRESULT CALLBACK compatibility_window_proc(
    HWND window, UINT message, WPARAM wparam, LPARAM lparam
) {
    switch (message) {
    case WM_COMMAND:
        if (LOWORD(wparam) == BUTTON_CONTROL_ID
            && HIWORD(wparam) == BN_CLICKED
            && (HWND)lparam != NULL) {
            InterlockedIncrement(&button_click_count);
            return 0;
        }
        break;
    case WM_CLOSE:
        DestroyWindow(window);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    default:
        break;
    }
    return DefWindowProcA(window, message, wparam, lparam);
}

static int fail(const char *operation) {
    fprintf(stderr, "%s failed (Win32 error %lu)\n",
            operation, (unsigned long)GetLastError());
    return 0;
}

int main(void) {
    INITCOMMONCONTROLSEX common_controls = {0};
    common_controls.dwSize = sizeof(common_controls);
    common_controls.dwICC = ICC_LISTVIEW_CLASSES;
    if (!InitCommonControlsEx(&common_controls)) {
        return fail("InitCommonControlsEx");
    }

    HINSTANCE instance = GetModuleHandleA(NULL);
    WNDCLASSEXA window_class = {0};
    window_class.cbSize = sizeof(window_class);
    window_class.lpfnWndProc = compatibility_window_proc;
    window_class.hInstance = instance;
    window_class.lpszClassName = WINDOW_CLASS_NAME;
    if (RegisterClassExA(&window_class) == 0) {
        return fail("RegisterClassExA");
    }

    HWND window = CreateWindowExA(
        0, WINDOW_CLASS_NAME, "NexaOS compatibility fixture",
        WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT,
        640, 360, NULL, NULL, instance, NULL
    );
    if (window == NULL) {
        return fail("CreateWindowExA");
    }

    HWND edit = CreateWindowExA(
        WS_EX_CLIENTEDGE, "EDIT", "Compatibility input",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
        16, 16, 280, 28, window, (HMENU)(INT_PTR)EDIT_CONTROL_ID,
        instance, NULL
    );
    HWND button = CreateWindowExA(
        0, "BUTTON", "Run compatibility action",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
        16, 56, 220, 32, window, (HMENU)(INT_PTR)BUTTON_CONTROL_ID,
        instance, NULL
    );
    HWND list = CreateWindowExA(
        WS_EX_CLIENTEDGE, WC_LISTVIEWA, "",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | LVS_REPORT | LVS_SINGLESEL,
        16, 104, 560, 180, window, (HMENU)(INT_PTR)LIST_CONTROL_ID,
        instance, NULL
    );
    if (edit == NULL || button == NULL || list == NULL) {
        DestroyWindow(window);
        return fail("CreateWindowExA child controls");
    }

    ShowWindow(window, SW_SHOW);
    UpdateWindow(window);
    if (!IsWindowVisible(window) || !IsWindowVisible(edit)
        || !IsWindowVisible(button) || !IsWindowVisible(list)) {
        DestroyWindow(window);
        return fail("Win32 child control visibility");
    }

    char edit_text[128] = {0};
    if (GetWindowTextA(edit, edit_text, (int)sizeof(edit_text)) <= 0
        || strcmp(edit_text, "Compatibility input") != 0) {
        DestroyWindow(window);
        return fail("Edit control text retrieval");
    }
    SendMessageA(edit, EM_SETSEL, 0, 13);
    SendMessageA(edit, EM_REPLACESEL, TRUE, (LPARAM)"Win32");
    ZeroMemory(edit_text, sizeof(edit_text));
    GetWindowTextA(edit, edit_text, (int)sizeof(edit_text));
    if (strcmp(edit_text, "Win32 input") != 0) {
        fprintf(stderr, "Edit control text replacement returned: %s\n", edit_text);
        DestroyWindow(window);
        return 1;
    }

    SendMessageA(button, BM_CLICK, 0, 0);
    if (InterlockedCompareExchange(&button_click_count, 0, 0) != 1) {
        DestroyWindow(window);
        return fail("Button click notification");
    }

    LVCOLUMNA column = {0};
    column.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_SUBITEM;
    column.pszText = "Compatibility fixture";
    column.cx = 320;
    column.iSubItem = 0;
    if (SendMessageA(list, LVM_INSERTCOLUMNA, 0, (LPARAM)&column) < 0) {
        DestroyWindow(window);
        return fail("List-view column insertion");
    }

    LVITEMA item = {0};
    item.mask = LVIF_TEXT;
    item.iItem = 0;
    item.pszText = "Wine GUI control";
    if (SendMessageA(list, LVM_INSERTITEMA, 0, (LPARAM)&item) < 0) {
        DestroyWindow(window);
        return fail("List-view item insertion");
    }

    char item_text[128] = {0};
    LVITEMA query = {0};
    query.iSubItem = 0;
    query.pszText = item_text;
    query.cchTextMax = (int)sizeof(item_text);
    if (SendMessageA(list, LVM_GETITEMTEXTA, 0, (LPARAM)&query) <= 0
        || strcmp(item_text, "Wine GUI control") != 0) {
        fprintf(stderr, "List-view item retrieval returned: %s\n", item_text);
        DestroyWindow(window);
        return 1;
    }

    if (!PostMessageA(window, WM_CLOSE, 0, 0)) {
        DestroyWindow(window);
        return fail("PostMessageA(WM_CLOSE)");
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

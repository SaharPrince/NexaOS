#include <windows.h>
#include <stdio.h>

#define GDI_SUCCESS_MARKER "NEXAOS_WIN32_GDI_OK"

static int fail_gdi(const char *operation) {
    fprintf(stderr, "%s failed (Win32 error %lu)\n",
            operation, (unsigned long)GetLastError());
    return 1;
}

int main(void) {
    HDC screen = GetDC(NULL);
    if (screen == NULL) {
        return fail_gdi("GetDC");
    }

    HDC memory = CreateCompatibleDC(screen);
    if (memory == NULL) {
        ReleaseDC(NULL, screen);
        return fail_gdi("CreateCompatibleDC");
    }

    HBITMAP bitmap = CreateCompatibleBitmap(screen, 360, 120);
    if (bitmap == NULL) {
        DeleteDC(memory);
        ReleaseDC(NULL, screen);
        return fail_gdi("CreateCompatibleBitmap");
    }
    HGDIOBJ previous_bitmap = SelectObject(memory, bitmap);
    if (previous_bitmap == NULL || previous_bitmap == HGDI_ERROR) {
        DeleteObject(bitmap);
        DeleteDC(memory);
        ReleaseDC(NULL, screen);
        return fail_gdi("SelectObject(bitmap)");
    }

    RECT canvas = {0, 0, 360, 120};
    if (FillRect(memory, &canvas, (HBRUSH)GetStockObject(WHITE_BRUSH)) == 0) {
        SelectObject(memory, previous_bitmap);
        DeleteObject(bitmap);
        DeleteDC(memory);
        ReleaseDC(NULL, screen);
        return fail_gdi("FillRect");
    }

    HPEN pen = CreatePen(PS_SOLID, 2, RGB(20, 80, 160));
    if (pen == NULL) {
        SelectObject(memory, previous_bitmap);
        DeleteObject(bitmap);
        DeleteDC(memory);
        ReleaseDC(NULL, screen);
        return fail_gdi("CreatePen");
    }
    HGDIOBJ previous_pen = SelectObject(memory, pen);
    if (previous_pen == NULL || previous_pen == HGDI_ERROR) {
        DeleteObject(pen);
        SelectObject(memory, previous_bitmap);
        DeleteObject(bitmap);
        DeleteDC(memory);
        ReleaseDC(NULL, screen);
        return fail_gdi("SelectObject(pen)");
    }
    if (!Rectangle(memory, 4, 4, 100, 70)
        || !MoveToEx(memory, 110, 60, NULL)
        || !LineTo(memory, 340, 60)) {
        SelectObject(memory, previous_pen);
        DeleteObject(pen);
        SelectObject(memory, previous_bitmap);
        DeleteObject(bitmap);
        DeleteDC(memory);
        ReleaseDC(NULL, screen);
        return fail_gdi("GDI shape rendering");
    }

    HFONT font = CreateFontW(
        -18, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, L"Arial"
    );
    if (font == NULL) {
        SelectObject(memory, previous_pen);
        DeleteObject(pen);
        SelectObject(memory, previous_bitmap);
        DeleteObject(bitmap);
        DeleteDC(memory);
        ReleaseDC(NULL, screen);
        return fail_gdi("CreateFontW");
    }
    HGDIOBJ previous_font = SelectObject(memory, font);
    if (previous_font == NULL || previous_font == HGDI_ERROR) {
        DeleteObject(font);
        SelectObject(memory, previous_pen);
        DeleteObject(pen);
        SelectObject(memory, previous_bitmap);
        DeleteObject(bitmap);
        DeleteDC(memory);
        ReleaseDC(NULL, screen);
        return fail_gdi("SelectObject(font)");
    }

    static const WCHAR label[] = L"NexaOS GDI compatibility";
    SIZE text_size = {0};
    SetBkMode(memory, TRANSPARENT);
    SetTextColor(memory, RGB(25, 25, 25));
    if (!GetTextExtentPoint32W(memory, label, (int)(sizeof(label) / sizeof(label[0]) - 1), &text_size)
        || text_size.cx <= 0 || text_size.cy <= 0
        || !TextOutW(memory, 12, 82, label, (int)(sizeof(label) / sizeof(label[0]) - 1))) {
        SelectObject(memory, previous_font);
        DeleteObject(font);
        SelectObject(memory, previous_pen);
        DeleteObject(pen);
        SelectObject(memory, previous_bitmap);
        DeleteObject(bitmap);
        DeleteDC(memory);
        ReleaseDC(NULL, screen);
        return fail_gdi("GDI text measurement/rendering");
    }

    COLORREF marker = RGB(1, 2, 3);
    if (SetPixel(memory, 350, 110, marker) == CLR_INVALID
        || GetPixel(memory, 350, 110) != marker) {
        SelectObject(memory, previous_font);
        DeleteObject(font);
        SelectObject(memory, previous_pen);
        DeleteObject(pen);
        SelectObject(memory, previous_bitmap);
        DeleteObject(bitmap);
        DeleteDC(memory);
        ReleaseDC(NULL, screen);
        return fail_gdi("GDI pixel round-trip");
    }

    SelectObject(memory, previous_font);
    SelectObject(memory, previous_pen);
    SelectObject(memory, previous_bitmap);
    BOOL objects_deleted = DeleteObject(font)
        && DeleteObject(pen)
        && DeleteObject(bitmap);
    BOOL dc_deleted = DeleteDC(memory);
    ReleaseDC(NULL, screen);
    if (!objects_deleted || !dc_deleted) {
        return fail_gdi("GDI object/DC cleanup");
    }

    puts(GDI_SUCCESS_MARKER);
    fflush(stdout);
    return 0;
}

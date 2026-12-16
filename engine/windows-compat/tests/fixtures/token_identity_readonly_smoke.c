#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>

#define SUCCESS_MARKER "NEXAOS_WINDOWS_TOKEN_QUERY_OK"
#define MAX_TOKEN_INFO_BYTES (64U * 1024U)
#define MAX_TOKEN_ENTRIES 1024U

static int read_token_information(
    HANDLE token,
    TOKEN_INFORMATION_CLASS information_class,
    BYTE **buffer,
    DWORD *buffer_size
) {
    DWORD needed = 0;
    BYTE *memory;

    *buffer = NULL;
    *buffer_size = 0;

    if (GetTokenInformation(token, information_class, NULL, 0, &needed)) {
        fprintf(stderr, "GetTokenInformation unexpectedly succeeded for size query\n");
        return 0;
    }
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER
        || needed == 0 || needed > MAX_TOKEN_INFO_BYTES) {
        fprintf(stderr,
                "GetTokenInformation size query failed (class %u, error %lu, size %lu)\n",
                (unsigned int)information_class,
                (unsigned long)GetLastError(),
                (unsigned long)needed);
        return 0;
    }

    memory = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, needed);
    if (memory == NULL) {
        fprintf(stderr, "HeapAlloc for token information failed\n");
        return 0;
    }

    if (!GetTokenInformation(token, information_class, memory, needed, &needed)) {
        fprintf(stderr,
                "GetTokenInformation failed (class %u, error %lu)\n",
                (unsigned int)information_class, (unsigned long)GetLastError());
        HeapFree(GetProcessHeap(), 0, memory);
        return 0;
    }

    *buffer = memory;
    *buffer_size = needed;
    return 1;
}

int main(void) {
    HANDLE token = NULL;
    BYTE *user_buffer = NULL;
    BYTE *groups_buffer = NULL;
    BYTE *privileges_buffer = NULL;
    DWORD user_size = 0;
    DWORD groups_size = 0;
    DWORD privileges_size = 0;
    TOKEN_USER *user;
    TOKEN_GROUPS *groups;
    TOKEN_PRIVILEGES *privileges;
    SID_IDENTIFIER_AUTHORITY nt_authority = SECURITY_NT_AUTHORITY;
    PSID administrators_sid = NULL;
    BOOL is_administrator = FALSE;
    DWORD index;
    int result = 1;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        fprintf(stderr, "OpenProcessToken(TOKEN_QUERY) failed (error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }

    if (!read_token_information(token, TokenUser, &user_buffer, &user_size)
        || !read_token_information(token, TokenGroups, &groups_buffer, &groups_size)
        || !read_token_information(token, TokenPrivileges, &privileges_buffer, &privileges_size)) {
        goto cleanup;
    }

    if (user_size < sizeof(TOKEN_USER)
        || groups_size < sizeof(TOKEN_GROUPS)
        || privileges_size < sizeof(TOKEN_PRIVILEGES)) {
        fprintf(stderr, "GetTokenInformation returned an undersized structure\n");
        goto cleanup;
    }

    user = (TOKEN_USER *)user_buffer;
    groups = (TOKEN_GROUPS *)groups_buffer;
    privileges = (TOKEN_PRIVILEGES *)privileges_buffer;

    if (user->User.Sid == NULL || !IsValidSid(user->User.Sid)
        || GetLengthSid(user->User.Sid) == 0) {
        fprintf(stderr, "TokenUser returned an invalid SID\n");
        goto cleanup;
    }
    if (groups->GroupCount > MAX_TOKEN_ENTRIES
        || privileges->PrivilegeCount > MAX_TOKEN_ENTRIES
        || FIELD_OFFSET(TOKEN_GROUPS, Groups)
            + groups->GroupCount * sizeof(SID_AND_ATTRIBUTES) > groups_size
        || FIELD_OFFSET(TOKEN_PRIVILEGES, Privileges)
            + privileges->PrivilegeCount * sizeof(LUID_AND_ATTRIBUTES) > privileges_size) {
        fprintf(stderr, "Token group or privilege data exceeded the fixture bounds\n");
        goto cleanup;
    }

    for (index = 0; index < groups->GroupCount; ++index) {
        if (groups->Groups[index].Sid == NULL
            || !IsValidSid(groups->Groups[index].Sid)) {
            fprintf(stderr, "TokenGroups returned an invalid SID at index %lu\n",
                    (unsigned long)index);
            goto cleanup;
        }
    }

    if (!AllocateAndInitializeSid(
            &nt_authority, 2,
            SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
            0, 0, 0, 0, 0, 0, &administrators_sid)) {
        fprintf(stderr, "AllocateAndInitializeSid(Administrators) failed (error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }

    if (!CheckTokenMembership(NULL, administrators_sid, &is_administrator)) {
        fprintf(stderr, "CheckTokenMembership failed (error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }

    /* The fixture observes membership only. It never enables privileges,
       changes token groups, impersonates another account, or elevates. */
    printf("Process token: %lu groups, %lu privileges, Administrators membership: %s\n",
           (unsigned long)groups->GroupCount,
           (unsigned long)privileges->PrivilegeCount,
           is_administrator ? "yes" : "no");

    result = 0;

cleanup:
    if (administrators_sid != NULL) FreeSid(administrators_sid);
    if (privileges_buffer != NULL) HeapFree(GetProcessHeap(), 0, privileges_buffer);
    if (groups_buffer != NULL) HeapFree(GetProcessHeap(), 0, groups_buffer);
    if (user_buffer != NULL) HeapFree(GetProcessHeap(), 0, user_buffer);
    if (token != NULL) CloseHandle(token);
    if (result == 0) {
        puts(SUCCESS_MARKER);
        fflush(stdout);
    }
    return result;
}

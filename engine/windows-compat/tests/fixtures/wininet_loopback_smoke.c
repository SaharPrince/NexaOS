#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <wininet.h>
#include <stdio.h>
#include <string.h>

#define WININET_SUCCESS_MARKER "NEXAOS_WININET_LOOPBACK_OK"

typedef struct local_http_server {
    SOCKET listener;
    LONG result;
} local_http_server;

static int send_all(SOCKET socket_handle, const char *data, int length) {
    int offset = 0;
    while (offset < length) {
        int sent = send(socket_handle, data + offset, length - offset, 0);
        if (sent == SOCKET_ERROR || sent == 0) return 0;
        offset += sent;
    }
    return 1;
}

static DWORD WINAPI serve_one_http_request(LPVOID parameter) {
    local_http_server *server = (local_http_server *)parameter;
    SOCKET client = INVALID_SOCKET;
    fd_set readable;
    struct timeval timeout;
    char request[2048] = {0};
    size_t used = 0;
    int ready;

    FD_ZERO(&readable);
    FD_SET(server->listener, &readable);
    timeout.tv_sec = 6;
    timeout.tv_usec = 0;
    ready = select(0, &readable, NULL, NULL, &timeout);
    if (ready != 1) {
        server->result = 1;
        return 1;
    }

    client = accept(server->listener, NULL, NULL);
    if (client == INVALID_SOCKET) {
        server->result = 2;
        return 2;
    }

    while (used < sizeof(request) - 1) {
        int received = recv(
            client, request + used, (int)(sizeof(request) - 1 - used), 0
        );
        if (received == SOCKET_ERROR || received == 0) {
            server->result = 3;
            closesocket(client);
            return 3;
        }
        used += (size_t)received;
        request[used] = '\0';
        if (strstr(request, "\r\n\r\n") != NULL) break;
    }
    if (strncmp(request, "GET /nexaos-compat HTTP/1.1\r\n", 29) != 0) {
        server->result = 4;
        closesocket(client);
        return 4;
    }

    static const char body[] = "NEXAOS_LOCAL_HTTP_OK";
    char response[256];
    int header_length = snprintf(
        response,
        sizeof(response),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/plain\r\n"
        "Content-Length: %lu\r\n"
        "Connection: close\r\n\r\n",
        (unsigned long)(sizeof(body) - 1)
    );
    if (header_length < 0
        || (size_t)header_length + sizeof(body) - 1 > sizeof(response)) {
        server->result = 5;
        closesocket(client);
        return 5;
    }
    memcpy(response + header_length, body, sizeof(body) - 1);
    if (!send_all(
            client,
            response,
            header_length + (int)(sizeof(body) - 1))) {
        server->result = 6;
        closesocket(client);
        return 6;
    }

    shutdown(client, SD_SEND);
    closesocket(client);
    server->result = 0;
    return 0;
}

int main(void) {
    WSADATA startup_data;
    SOCKET listener = INVALID_SOCKET;
    struct sockaddr_in endpoint;
    int endpoint_length = sizeof(endpoint);
    local_http_server server;
    HANDLE server_thread = NULL;
    DWORD server_thread_id = 0;
    HINTERNET session = NULL;
    HINTERNET connection = NULL;
    HINTERNET request = NULL;
    DWORD status_code = 0;
    DWORD status_size = sizeof(status_code);
    DWORD available = 0;
    DWORD received = 0;
    char response_body[128] = {0};
    size_t body_used = 0;
    int startup = WSAStartup(MAKEWORD(2, 2), &startup_data);
    int result = 1;

    if (startup != 0) {
        fprintf(stderr, "WSAStartup failed (%d)\n", startup);
        return 1;
    }
    if (LOBYTE(startup_data.wVersion) != 2
        || HIBYTE(startup_data.wVersion) != 2) {
        fprintf(stderr, "Winsock 2.2 was not negotiated for the HTTP fixture\n");
        goto cleanup;
    }

    listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET) {
        fprintf(stderr, "socket(local HTTP server) failed (%d)\n", WSAGetLastError());
        goto cleanup;
    }
    ZeroMemory(&endpoint, sizeof(endpoint));
    endpoint.sin_family = AF_INET;
    endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    endpoint.sin_port = 0;
    if (bind(listener, (const struct sockaddr *)&endpoint, sizeof(endpoint)) == SOCKET_ERROR
        || listen(listener, 1) == SOCKET_ERROR
        || getsockname(listener, (struct sockaddr *)&endpoint, &endpoint_length) == SOCKET_ERROR) {
        fprintf(stderr, "local HTTP server setup failed (%d)\n", WSAGetLastError());
        goto cleanup;
    }

    server.listener = listener;
    server.result = -1;
    server_thread = CreateThread(
        NULL, 0, serve_one_http_request, &server, 0, &server_thread_id
    );
    if (server_thread == NULL) {
        fprintf(stderr, "CreateThread(local HTTP server) failed (%lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }

    session = InternetOpenW(
        L"NexaOS-Compatibility-Fixture/1.0",
        INTERNET_OPEN_TYPE_DIRECT,
        NULL,
        NULL,
        0
    );
    if (session == NULL) {
        fprintf(stderr, "InternetOpenW failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }
    {
        DWORD timeout_ms = 4000;
        InternetSetOptionW(session, INTERNET_OPTION_CONNECT_TIMEOUT,
                           &timeout_ms, sizeof(timeout_ms));
        InternetSetOptionW(session, INTERNET_OPTION_SEND_TIMEOUT,
                           &timeout_ms, sizeof(timeout_ms));
        InternetSetOptionW(session, INTERNET_OPTION_RECEIVE_TIMEOUT,
                           &timeout_ms, sizeof(timeout_ms));
    }

    connection = InternetConnectW(
        session, L"127.0.0.1", ntohs(endpoint.sin_port),
        NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0
    );
    if (connection == NULL) {
        fprintf(stderr, "InternetConnectW failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }

    request = HttpOpenRequestW(
        connection,
        L"GET",
        L"/nexaos-compat",
        NULL,
        NULL,
        NULL,
        INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE | INTERNET_FLAG_NO_UI,
        0
    );
    if (request == NULL) {
        fprintf(stderr, "HttpOpenRequestW failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }
    if (!HttpSendRequestW(request, NULL, 0, NULL, 0)) {
        fprintf(stderr, "HttpSendRequestW failed (Win32 error %lu)\n",
                (unsigned long)GetLastError());
        goto cleanup;
    }

    if (!HttpQueryInfoW(
            request,
            HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER,
            &status_code,
            &status_size,
            NULL)
        || status_code != 200) {
        fprintf(stderr, "WinINet returned an unexpected HTTP status (%lu, error %lu)\n",
                (unsigned long)status_code, (unsigned long)GetLastError());
        goto cleanup;
    }

    for (;;) {
        if (!InternetReadFile(
                request,
                response_body + body_used,
                (DWORD)(sizeof(response_body) - 1 - body_used),
                &received)) {
            fprintf(stderr, "InternetReadFile failed (Win32 error %lu)\n",
                    (unsigned long)GetLastError());
            goto cleanup;
        }
        if (received == 0) break;
        body_used += received;
        if (body_used >= sizeof(response_body)) {
            fprintf(stderr, "WinINet response exceeded its fixture buffer\n");
            goto cleanup;
        }
    }
    response_body[body_used] = '\0';
    if (strcmp(response_body, "NEXAOS_LOCAL_HTTP_OK") != 0) {
        fprintf(stderr, "WinINet response body did not match the loopback fixture\n");
        goto cleanup;
    }
    result = 0;

cleanup:
    if (request != NULL) InternetCloseHandle(request);
    if (connection != NULL) InternetCloseHandle(connection);
    if (session != NULL) InternetCloseHandle(session);

    if (server_thread != NULL) {
        DWORD wait_result = WaitForSingleObject(server_thread, 8000);
        if (wait_result != WAIT_OBJECT_0) {
            if (listener != INVALID_SOCKET) {
                closesocket(listener);
                listener = INVALID_SOCKET;
            }
            WaitForSingleObject(server_thread, 1000);
            if (result == 0) {
                fprintf(stderr, "Local HTTP server thread did not complete cleanly\n");
                result = 1;
            }
        } else if (server.result != 0 && result == 0) {
            fprintf(stderr, "Local HTTP server fixture failed (%ld)\n", server.result);
            result = 1;
        }
        CloseHandle(server_thread);
    }
    if (listener != INVALID_SOCKET) closesocket(listener);
    WSACleanup();

    if (result == 0) {
        puts(WININET_SUCCESS_MARKER);
        fflush(stdout);
    }
    return result;
}

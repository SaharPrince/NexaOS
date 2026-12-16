#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>

#define WINSOCK_SUCCESS_MARKER "NEXAOS_WINSOCK_LOOPBACK_OK"

static int fail_winsock(const char *operation) {
    fprintf(stderr, "%s failed (Winsock error %d)\n",
            operation, WSAGetLastError());
    return 0;
}

static int send_exact(SOCKET socket_handle, const char *data, int length) {
    int offset = 0;
    while (offset < length) {
        int sent = send(socket_handle, data + offset, length - offset, 0);
        if (sent == SOCKET_ERROR || sent == 0) return 0;
        offset += sent;
    }
    return 1;
}

static int receive_exact(SOCKET socket_handle, char *data, int length) {
    int offset = 0;
    while (offset < length) {
        int received = recv(socket_handle, data + offset, length - offset, 0);
        if (received == SOCKET_ERROR || received == 0) return 0;
        offset += received;
    }
    return 1;
}

int main(void) {
    WSADATA startup_data;
    int startup_result = WSAStartup(MAKEWORD(2, 2), &startup_data);
    if (startup_result != 0) {
        fprintf(stderr, "WSAStartup(2.2) failed (%d)\n", startup_result);
        return 1;
    }

    int exit_code = 1;
    SOCKET listener = INVALID_SOCKET;
    SOCKET client = INVALID_SOCKET;
    SOCKET accepted = INVALID_SOCKET;
    if (LOBYTE(startup_data.wVersion) != 2 || HIBYTE(startup_data.wVersion) != 2) {
        fprintf(stderr, "Winsock did not negotiate version 2.2\n");
        goto cleanup;
    }

    listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET) {
        fail_winsock("socket(listener)");
        goto cleanup;
    }

    struct sockaddr_in endpoint;
    ZeroMemory(&endpoint, sizeof(endpoint));
    endpoint.sin_family = AF_INET;
    endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    endpoint.sin_port = 0;
    if (bind(listener, (const struct sockaddr *)&endpoint, sizeof(endpoint)) == SOCKET_ERROR) {
        fail_winsock("bind(loopback)");
        goto cleanup;
    }
    if (listen(listener, 1) == SOCKET_ERROR) {
        fail_winsock("listen(loopback)");
        goto cleanup;
    }

    int endpoint_length = sizeof(endpoint);
    if (getsockname(listener, (struct sockaddr *)&endpoint, &endpoint_length) == SOCKET_ERROR) {
        fail_winsock("getsockname(loopback)");
        goto cleanup;
    }
    if (endpoint.sin_addr.s_addr != htonl(INADDR_LOOPBACK) || endpoint.sin_port == 0) {
        fprintf(stderr, "loopback listener returned an invalid endpoint\n");
        goto cleanup;
    }

    client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (client == INVALID_SOCKET) {
        fail_winsock("socket(client)");
        goto cleanup;
    }
    if (connect(client, (const struct sockaddr *)&endpoint, sizeof(endpoint)) == SOCKET_ERROR) {
        fail_winsock("connect(loopback)");
        goto cleanup;
    }

    accepted = accept(listener, NULL, NULL);
    if (accepted == INVALID_SOCKET) {
        fail_winsock("accept(loopback)");
        goto cleanup;
    }

    static const char client_message[] = "NexaOS loopback client-to-server";
    static const char server_message[] = "NexaOS loopback server-to-client";
    char received[sizeof(client_message)];

    if (!send_exact(client, client_message, (int)sizeof(client_message))) {
        fail_winsock("send(client-to-server)");
        goto cleanup;
    }
    if (!receive_exact(accepted, received, (int)sizeof(client_message))
        || memcmp(received, client_message, sizeof(client_message)) != 0) {
        fprintf(stderr, "loopback server did not receive the exact client payload\n");
        goto cleanup;
    }

    if (!send_exact(accepted, server_message, (int)sizeof(server_message))) {
        fail_winsock("send(server-to-client)");
        goto cleanup;
    }
    if (!receive_exact(client, received, (int)sizeof(server_message))
        || memcmp(received, server_message, sizeof(server_message)) != 0) {
        fprintf(stderr, "loopback client did not receive the exact server payload\n");
        goto cleanup;
    }

    exit_code = 0;

cleanup:
    if (accepted != INVALID_SOCKET) closesocket(accepted);
    if (client != INVALID_SOCKET) closesocket(client);
    if (listener != INVALID_SOCKET) closesocket(listener);
    WSACleanup();

    if (exit_code == 0) {
        puts(WINSOCK_SUCCESS_MARKER);
        fflush(stdout);
    }
    return exit_code;
}

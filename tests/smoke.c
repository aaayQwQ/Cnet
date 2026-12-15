#include "cnet.h"

#include <arpa/inet.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static const char expected[] = "CNet v1.0.0";

static int
handle_request(const cnet_request *request, cnet_response *response,
               void *userdata)
{
    const char *method = cnet_request_method(request);
    const char *body;
    size_t body_size;

    (void)userdata;
    if (strcmp(cnet_request_target(request), "/health") != 0 ||
        strcmp(cnet_request_header(request, "X-CNet-Test"), "present") != 0)
        return CNET_ERROR;

    body = (const char *)cnet_request_body(request, &body_size);
    if (strcmp(method, "GET") == 0) {
        if (body_size != 0)
            return CNET_ERROR;
    } else if (strcmp(method, "POST") == 0) {
        if (body_size != 11 || memcmp(body, "hello world", 11) != 0)
            return CNET_ERROR;
    } else {
        return CNET_ERROR;
    }

    if (cnet_response_set_header(response, "Content-Type", "text/plain") != CNET_OK)
        return CNET_ERROR;
    return cnet_response_set_body(response, expected, strlen(expected));
}

static void *
run_cnet_server(void *argument)
{
    (void)cnet_server_listen((cnet_server *)argument);
    return NULL;
}

struct raw_server {
    int listener;
};

static void *
run_chunked_server(void *argument)
{
    struct raw_server *server = (struct raw_server *)argument;
    static const char response[] =
        "HTTP/1.1 200 OK\r\n"
        "Transfer-Encoding: chunked\r\n"
        "Connection: close\r\n"
        "X-Chunked-Test: yes\r\n"
        "\r\n"
        "5\r\nhello\r\n"
        "6\r\n world\r\n"
        "0\r\n"
        "X-Trailer: ignored\r\n"
        "\r\n";
    int client = accept(server->listener, NULL, NULL);

    if (client >= 0) {
        size_t offset = 0;
        while (offset < sizeof(response) - 1) {
            ssize_t written = send(client, response + offset,
                                   sizeof(response) - 1 - offset, 0);
            if (written <= 0)
                break;
            offset += (size_t)written;
        }
        close(client);
    }
    return NULL;
}

static int
raw_chunked_request(void)
{
    static const char request[] =
        "POST /health HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "X-CNet-Test: present\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "5\r\nhello\r\n"
        "6\r\n world\r\n"
        "0\r\n\r\n";
    char response[4096];
    size_t used = 0;
    struct sockaddr_in address;
    int socket_fd = socket(AF_INET, SOCK_STREAM, 0);

    if (socket_fd < 0)
        return -1;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(39173);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(socket_fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        close(socket_fd);
        return -1;
    }

    {
        size_t sent = 0;
        while (sent < sizeof(request) - 1) {
            ssize_t amount = send(socket_fd, request + sent,
                                  sizeof(request) - 1 - sent, 0);
            if (amount <= 0) {
                close(socket_fd);
                return -1;
            }
            sent += (size_t)amount;
        }
    }

    while (used + 1 < sizeof(response)) {
        ssize_t amount = recv(socket_fd, response + used,
                              sizeof(response) - used - 1, 0);
        if (amount == 0)
            break;
        if (amount < 0) {
            close(socket_fd);
            return -1;
        }
        used += (size_t)amount;
    }
    close(socket_fd);
    response[used] = '\0';
    return strstr(response, "HTTP/1.1 200 OK\r\n") != NULL &&
           strstr(response, expected) != NULL ? 0 : -1;
}

static int
chunked_client_test(void)
{
    struct raw_server server;
    struct sockaddr_in address;
    pthread_t thread;
    cnet_response *response = NULL;
    const char *body;
    size_t body_size;
    int reuse = 1;
    int result = -1;

    server.listener = socket(AF_INET, SOCK_STREAM, 0);
    if (server.listener < 0)
        return -1;
    (void)setsockopt(server.listener, SOL_SOCKET, SO_REUSEADDR,
                     &reuse, sizeof(reuse));
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(39174);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(server.listener, (struct sockaddr *)&address, sizeof(address)) != 0 ||
        listen(server.listener, 1) != 0) {
        close(server.listener);
        return -1;
    }
    if (pthread_create(&thread, NULL, run_chunked_server, &server) != 0) {
        close(server.listener);
        return -1;
    }

    if (cnet_get("http://127.0.0.1:39174/chunked", 5000, &response) == CNET_OK) {
        body = (const char *)cnet_response_body(response, &body_size);
        if (cnet_response_status(response) == 200 && body_size == 11 &&
            memcmp(body, "hello world", 11) == 0 &&
            strcmp(cnet_response_header(response, "X-Chunked-Test"), "yes") == 0)
            result = 0;
        cnet_response_free(response);
    }

    (void)pthread_join(thread, NULL);
    close(server.listener);
    return result;
}

int
main(void)
{
    cnet_server *server;
    cnet_response *response = NULL;
    const cnet_header headers[] = { { "X-CNet-Test", "present" } };
    pthread_t thread;
    const char *body;
    size_t body_size;
    int result = 1;

    if (cnet_init() != CNET_OK) {
        fprintf(stderr, "cnet_init: %s\n", cnet_last_error());
        return 1;
    }

    if (strcmp(cnet_version(), "1.0.0") != 0) {
        fprintf(stderr, "Unexpected version: %s\n", cnet_version());
        goto done;
    }

    server = cnet_server_create("127.0.0.1", 39173, 5000, 1024,
                                handle_request, NULL);
    if (server == NULL) {
        fprintf(stderr, "cnet_server_create: %s\n", cnet_last_error());
        goto done;
    }

    if (pthread_create(&thread, NULL, run_cnet_server, server) != 0) {
        fprintf(stderr, "pthread_create failed\n");
        cnet_server_free(server);
        goto done;
    }

    if (cnet_request_send_ex("GET", "http://127.0.0.1:39173/health",
            headers, 1, NULL, 0, 5000, &response) != CNET_OK) {
        fprintf(stderr, "cnet_request_send_ex: %s\n", cnet_last_error());
        cnet_server_stop(server);
        (void)pthread_join(thread, NULL);
        cnet_server_free(server);
        goto done;
    }

    body = (const char *)cnet_response_body(response, &body_size);
    if (cnet_response_status(response) != 200 ||
        body_size != strlen(expected) || memcmp(body, expected, body_size) != 0 ||
        strcmp(cnet_response_header(response, "content-type"), "text/plain") != 0) {
        fprintf(stderr, "Unexpected HTTP response\n");
        cnet_response_free(response);
        cnet_server_stop(server);
        (void)pthread_join(thread, NULL);
        cnet_server_free(server);
        goto done;
    }
    cnet_response_free(response);
    response = NULL;

    if (raw_chunked_request() != 0) {
        fprintf(stderr, "Chunked server request test failed\n");
        cnet_server_stop(server);
        (void)pthread_join(thread, NULL);
        cnet_server_free(server);
        goto done;
    }

    cnet_server_stop(server);
    (void)pthread_join(thread, NULL);
    cnet_server_free(server);

    if (chunked_client_test() != 0) {
        fprintf(stderr, "Chunked client response test failed\n");
        goto done;
    }

    result = 0;

done:
    cnet_cleanup();
    return result;
}

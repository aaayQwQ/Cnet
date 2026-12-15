#define _POSIX_C_SOURCE 200809L

#include "cnet.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int
handle_tls_request(const cnet_request *request, cnet_response *response,
                   void *userdata)
{
    static const char body[] = "CNet TLS OK";
    (void)request;
    (void)userdata;
    return cnet_response_set_body(response, body, sizeof(body) - 1);
}

static void *
run_tls_server(void *argument)
{
    (void)cnet_server_listen((cnet_server *)argument);
    return NULL;
}

int
main(int argc, char **argv)
{
    static const char expected[] = "CNet TLS OK";
    cnet_server *server;
    cnet_response *response = NULL;
    pthread_t thread;
    const char *body;
    size_t body_size;
    int result = 1;

    if (argc != 3) {
        fprintf(stderr, "usage: %s CA_CERT_FILE SERVER_KEY_FILE\n", argv[0]);
        return 2;
    }
    if (setenv("SSL_CERT_FILE", argv[1], 1) != 0) {
        perror("setenv");
        return 1;
    }
    if (cnet_init() != CNET_OK) {
        fprintf(stderr, "cnet_init: %s\n", cnet_last_error());
        return 1;
    }

    server = cnet_server_create("127.0.0.1", 39175, 5000, 1024,
                                handle_tls_request, NULL);
    if (server == NULL) {
        fprintf(stderr, "cnet_server_create: %s\n", cnet_last_error());
        goto done;
    }
    if (cnet_server_enable_tls(server, argv[1], argv[2]) != CNET_OK) {
        fprintf(stderr, "cnet_server_enable_tls: %s\n", cnet_last_error());
        cnet_server_free(server);
        goto done;
    }
    if (pthread_create(&thread, NULL, run_tls_server, server) != 0) {
        fprintf(stderr, "pthread_create failed\n");
        cnet_server_free(server);
        goto done;
    }

    if (cnet_get("https://127.0.0.1:39175/health", 5000, &response) != CNET_OK) {
        fprintf(stderr, "cnet_get HTTPS: %s\n", cnet_last_error());
        cnet_server_stop(server);
        (void)pthread_join(thread, NULL);
        cnet_server_free(server);
        goto done;
    }

    body = (const char *)cnet_response_body(response, &body_size);
    if (cnet_response_status(response) == 200 &&
        body_size == sizeof(expected) - 1 &&
        memcmp(body, expected, body_size) == 0)
        result = 0;
    else
        fprintf(stderr, "Unexpected HTTPS response\n");

    cnet_response_free(response);
    cnet_server_stop(server);
    (void)pthread_join(thread, NULL);
    cnet_server_free(server);

done:
    cnet_cleanup();
    return result;
}

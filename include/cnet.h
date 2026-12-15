/*
 * CNet - portable HTTP/1.1 and HTTPS library.
 *
 * Copyright (C) 2026 CNet contributors
 * SPDX-License-Identifier: LGPL-3.0-or-later
 */

#ifndef CNET_H
#define CNET_H 1

#include <stddef.h>

#if defined(CNET_STATIC)
# define CNET_API
#elif defined(_WIN32) && defined(CNET_BUILD_SHARED)
# define CNET_API __declspec(dllexport)
#elif defined(_WIN32)
# define CNET_API __declspec(dllimport)
#elif defined(__GNUC__) || defined(__clang__)
# define CNET_API __attribute__((visibility("default")))
#else
# define CNET_API
#endif

#if defined(_WIN32)
# define CNET_CALL __cdecl
#else
# define CNET_CALL
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct cnet_request cnet_request;
typedef struct cnet_response cnet_response;
typedef struct cnet_server cnet_server;

typedef struct cnet_header {
    const char *name;
    const char *value;
} cnet_header;

typedef int (CNET_CALL *cnet_handler)(
    const cnet_request *request,
    cnet_response *response,
    void *userdata);

enum {
    CNET_OK = 0,
    CNET_ERROR = -1
};

/* Library lifecycle. Call once per process/module before using CNet. */
CNET_API int CNET_CALL cnet_init(void);
CNET_API void CNET_CALL cnet_cleanup(void);
CNET_API const char *CNET_CALL cnet_version(void);
CNET_API const char *CNET_CALL cnet_last_error(void);

/* HTTP client. A successful call returns an owned response in *out. */
CNET_API int CNET_CALL cnet_request_send(
    const char *method,
    const char *url,
    const char *content_type,
    const void *body,
    size_t body_size,
    int timeout_ms,
    cnet_response **out);
CNET_API int CNET_CALL cnet_request_send_ex(
    const char *method,
    const char *url,
    const cnet_header *headers,
    size_t header_count,
    const void *body,
    size_t body_size,
    int timeout_ms,
    cnet_response **out);
CNET_API int CNET_CALL cnet_get(
    const char *url,
    int timeout_ms,
    cnet_response **out);
CNET_API int CNET_CALL cnet_post(
    const char *url,
    const char *content_type,
    const void *body,
    size_t body_size,
    int timeout_ms,
    cnet_response **out);

/* Response accessors. Body data is binary-safe; size excludes its extra NUL. */
CNET_API int CNET_CALL cnet_response_status(const cnet_response *response);
CNET_API const void *CNET_CALL cnet_response_body(
    const cnet_response *response,
    size_t *size);
CNET_API const char *CNET_CALL cnet_response_header(
    const cnet_response *response,
    const char *name);
CNET_API void CNET_CALL cnet_response_free(cnet_response *response);

/* Request accessors. Valid only during the server callback. */
CNET_API const char *CNET_CALL cnet_request_method(
    const cnet_request *request);
CNET_API const char *CNET_CALL cnet_request_target(
    const cnet_request *request);
CNET_API const void *CNET_CALL cnet_request_body(
    const cnet_request *request,
    size_t *size);
CNET_API const char *CNET_CALL cnet_request_header(
    const cnet_request *request,
    const char *name);

/* Response mutators. Header names/values must not contain control characters. */
CNET_API int CNET_CALL cnet_response_set_status(
    cnet_response *response,
    int status);
CNET_API int CNET_CALL cnet_response_set_header(
    cnet_response *response,
    const char *name,
    const char *value);
CNET_API int CNET_CALL cnet_response_set_body(
    cnet_response *response,
    const void *body,
    size_t size);

/*
 * Server API. cnet_server_listen() blocks in the calling thread.
 * Accepted connections are dispatched to worker threads. The handler may run
 * concurrently; protect shared userdata in the application.
 * Call cnet_server_stop() to end the accept loop. Call free only after listen
 * has returned. The certificate and private-key files are PEM files.
 */
CNET_API cnet_server *CNET_CALL cnet_server_create(
    const char *host,
    unsigned short port,
    int timeout_ms,
    size_t max_body,
    cnet_handler handler,
    void *userdata);
CNET_API int CNET_CALL cnet_server_enable_tls(
    cnet_server *server,
    const char *certificate_file,
    const char *private_key_file);
CNET_API int CNET_CALL cnet_server_listen(cnet_server *server);
CNET_API void CNET_CALL cnet_server_stop(cnet_server *server);
CNET_API void CNET_CALL cnet_server_free(cnet_server *server);

#ifdef __cplusplus
}
#endif

#endif /* CNET_H */

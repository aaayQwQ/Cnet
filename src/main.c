/*
 * CNet - portable HTTP/1.1 and HTTPS library.
 *
 * Copyright (C) 2026 CNet contributors
 * SPDX-License-Identifier: LGPL-3.0-or-later
 *
 * CNet deliberately keeps its public ABI independent from language runtimes.
 * Applications in other languages can call this library through their FFI.
 */

#define _POSIX_C_SOURCE 200809L

#include "cnet.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
#include <stdbool.h>

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#ifdef _WIN32
# define WIN32_LEAN_AND_MEAN
# include <winsock2.h>
# include <ws2tcpip.h>
# include <windows.h>
  typedef SOCKET cnet_socket;
# define CNET_INVALID_SOCKET INVALID_SOCKET
# define cnet_close_socket closesocket
# define CNET_THREAD_RETURN DWORD
# define CNET_THREAD_CALL WINAPI
#else
# include <arpa/inet.h>
# include <fcntl.h>
# include <netdb.h>
# include <pthread.h>
# include <signal.h>
# include <sys/select.h>
# include <sys/socket.h>
# include <sys/time.h>
# include <unistd.h>
# ifndef MSG_NOSIGNAL
#  define MSG_NOSIGNAL 0
# endif
  typedef int cnet_socket;
# define CNET_INVALID_SOCKET (-1)
# define cnet_close_socket close
# define CNET_THREAD_RETURN void *
# define CNET_THREAD_CALL
#endif

#define CNET_VERSION              "1.0.0"
#define CNET_DEFAULT_TIMEOUT_MS   15000
#define CNET_MAX_URL_SIZE         8192u
#define CNET_MAX_HEADER_SIZE      65536u
#define CNET_MAX_BODY_SIZE        (32u * 1024u * 1024u)
#define CNET_MAX_HEADERS          64u
#define CNET_MAX_HEADER_LINE      8192u
#define CNET_MAX_WORKERS          128u
#define CNET_LISTEN_BACKLOG       128
#define CNET_INITIAL_BUFFER_SIZE  8192u

typedef struct cnet_header_item {
  char *name;
  char *value;
} cnet_header_item;

typedef struct cnet_headers {
  cnet_header_item items[CNET_MAX_HEADERS];
  size_t count;
} cnet_headers;

struct cnet_response {
  int status;
  char *body;
  size_t body_size;
  cnet_headers headers;
};

struct cnet_request {
  char method[32];
  char target[CNET_MAX_URL_SIZE];
  char version[16];
  char *body;
  size_t body_size;
  cnet_headers headers;
};

#ifdef _WIN32
typedef CRITICAL_SECTION cnet_mutex;
typedef CONDITION_VARIABLE cnet_condition;
static void cnet_mutex_init(cnet_mutex *mutex) { InitializeCriticalSection(mutex); }
static void cnet_mutex_destroy(cnet_mutex *mutex) { DeleteCriticalSection(mutex); }
static void cnet_mutex_lock(cnet_mutex *mutex) { EnterCriticalSection(mutex); }
static void cnet_mutex_unlock(cnet_mutex *mutex) { LeaveCriticalSection(mutex); }
static void cnet_condition_init(cnet_condition *condition) { InitializeConditionVariable(condition); }
static void cnet_condition_destroy(cnet_condition *condition) { (void)condition; }
static void cnet_condition_wait(cnet_condition *condition, cnet_mutex *mutex)
{
  (void)SleepConditionVariableCS(condition, mutex, INFINITE);
}
static void cnet_condition_broadcast(cnet_condition *condition)
{
  WakeAllConditionVariable(condition);
}
#else
typedef pthread_mutex_t cnet_mutex;
typedef pthread_cond_t cnet_condition;
static void cnet_mutex_init(cnet_mutex *mutex) { (void)pthread_mutex_init(mutex, NULL); }
static void cnet_mutex_destroy(cnet_mutex *mutex) { (void)pthread_mutex_destroy(mutex); }
static void cnet_mutex_lock(cnet_mutex *mutex) { (void)pthread_mutex_lock(mutex); }
static void cnet_mutex_unlock(cnet_mutex *mutex) { (void)pthread_mutex_unlock(mutex); }
static void cnet_condition_init(cnet_condition *condition) { (void)pthread_cond_init(condition, NULL); }
static void cnet_condition_destroy(cnet_condition *condition) { (void)pthread_cond_destroy(condition); }
static void cnet_condition_wait(cnet_condition *condition, cnet_mutex *mutex)
{
  (void)pthread_cond_wait(condition, mutex);
}
static void cnet_condition_broadcast(cnet_condition *condition)
{
  (void)pthread_cond_broadcast(condition);
}
#endif

struct cnet_server {
  cnet_socket listener;
  SSL_CTX *tls_context;
  int secure;
  int timeout_ms;
  size_t max_body;
  cnet_handler handler;
  void *userdata;
  atomic_bool stopping;
  atomic_bool listen_started;
  atomic_flag listener_closed;
  cnet_mutex worker_mutex;
  cnet_condition worker_condition;
  size_t active_workers;
};

typedef struct cnet_worker_context {
  cnet_server *server;
  cnet_socket client;
} cnet_worker_context;

typedef struct cnet_url {
  char host[256];
  char port[6];
  char host_header[320];
  char target[CNET_MAX_URL_SIZE];
  int secure;
} cnet_url;

typedef struct cnet_transport {
  cnet_socket socket;
  SSL *ssl;
} cnet_transport;

typedef struct cnet_reader {
  cnet_transport transport;
  unsigned char data[CNET_INITIAL_BUFFER_SIZE];
  size_t offset;
  size_t length;
} cnet_reader;

typedef struct cnet_buffer {
  char *data;
  size_t length;
  size_t capacity;
} cnet_buffer;

static _Thread_local char cnet_error_buffer[512];

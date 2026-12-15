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

static void
cnet_set_error(const char *format, ...)
{
  va_list arguments;

  va_start(arguments, format);
  (void)vsnprintf(cnet_error_buffer, sizeof(cnet_error_buffer),
          format, arguments);
  va_end(arguments);
}

static void
cnet_set_ssl_error(const char *context)
{
  unsigned long code;
  char detail[256];

  code = ERR_get_error();
  detail[0] = '\0';
  if (code != 0)
    ERR_error_string_n(code, detail, sizeof(detail));

  if (detail[0] != '\0')
    cnet_set_error("%s: %s", context, detail);
  else
    cnet_set_error("%s", context);
}

static int
cnet_ascii_case_equal(const char *left, const char *right)
{
  while (*left != '\0' && *right != '\0') {
    if (tolower((unsigned char)*left) !=
      tolower((unsigned char)*right))
      return 0;
    left++;
    right++;
  }

  return *left == '\0' && *right == '\0';
}

static int
cnet_is_token_char(unsigned char character)
{
  if ((character >= '0' && character <= '9') ||
    (character >= 'A' && character <= 'Z') ||
    (character >= 'a' && character <= 'z'))
    return 1;

  return strchr("!#$%&'*+-.^_`|~", character) != NULL;
}

static int
cnet_valid_header_name(const char *name)
{
  const unsigned char *cursor = (const unsigned char *)name;

  if (name == NULL || *name == '\0')
    return 0;

  while (*cursor != '\0') {
    if (!cnet_is_token_char(*cursor))
      return 0;
    cursor++;
  }

  return 1;
}

static int
cnet_valid_header_value(const char *value)
{
  const unsigned char *cursor = (const unsigned char *)value;

  if (value == NULL)
    return 0;

  while (*cursor != '\0') {
    if (*cursor == '\r' || *cursor == '\n' ||
      (*cursor < 0x20 && *cursor != '\t') || *cursor == 0x7f)
      return 0;
    cursor++;
  }

  return 1;
}

static void
cnet_headers_clear(cnet_headers *headers)
{
  size_t index;

  for (index = 0; index < headers->count; index++) {
    free(headers->items[index].name);
    free(headers->items[index].value);
  }

  headers->count = 0;
}

static int
cnet_headers_add(cnet_headers *headers, const char *name, const char *value)
{
  cnet_header_item *header;

  if (headers->count >= CNET_MAX_HEADERS ||
    !cnet_valid_header_name(name) ||
    !cnet_valid_header_value(value))
    return CNET_ERROR;

  header = &headers->items[headers->count];
  header->name = strdup(name);
  header->value = strdup(value);

  if (header->name == NULL || header->value == NULL) {
    free(header->name);
    free(header->value);
    header->name = NULL;
    header->value = NULL;
    cnet_set_error("Out of memory while storing HTTP headers");
    return CNET_ERROR;
  }

  headers->count++;
  return CNET_OK;
}

static const char *
cnet_headers_get(const cnet_headers *headers, const char *name)
{
  size_t index;

  if (headers == NULL || name == NULL)
    return NULL;

  for (index = 0; index < headers->count; index++) {
    if (cnet_ascii_case_equal(headers->items[index].name, name))
      return headers->items[index].value;
  }

  return NULL;
}

static int
cnet_buffer_reserve(cnet_buffer *buffer, size_t extra)
{
  size_t required;
  size_t capacity;
  char *replacement;

  if (extra > SIZE_MAX - buffer->length - 1)
    return CNET_ERROR;

  required = buffer->length + extra + 1;
  if (required <= buffer->capacity)
    return CNET_OK;

  capacity = buffer->capacity == 0 ? CNET_INITIAL_BUFFER_SIZE :
               buffer->capacity;
  while (capacity < required) {
    if (capacity > SIZE_MAX / 2) {
      capacity = required;
      break;
    }
    capacity *= 2;
  }

  replacement = (char *)realloc(buffer->data, capacity);
  if (replacement == NULL) {
    cnet_set_error("Out of memory while growing an HTTP buffer");
    return CNET_ERROR;
  }

  buffer->data = replacement;
  buffer->capacity = capacity;
  return CNET_OK;
}

static int
cnet_buffer_append(cnet_buffer *buffer, const void *data, size_t size,
                   size_t maximum)
{
  if (size > maximum || buffer->length > maximum - size) {
    cnet_set_error("HTTP message exceeds the configured size limit");
    return CNET_ERROR;
  }

  if (cnet_buffer_reserve(buffer, size) != CNET_OK)
    return CNET_ERROR;

  if (size != 0)
    memcpy(buffer->data + buffer->length, data, size);

  buffer->length += size;
  buffer->data[buffer->length] = '\0';
  return CNET_OK;
}

static void
cnet_buffer_clear(cnet_buffer *buffer)
{
  free(buffer->data);
  buffer->data = NULL;
  buffer->length = 0;
  buffer->capacity = 0;
}

static int
cnet_socket_set_timeout(cnet_socket socket, int timeout_ms)
{
#ifdef _WIN32
  DWORD timeout = (DWORD)timeout_ms;

  if (setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO,
                   (const char *)&timeout, (int)sizeof(timeout)) != 0 ||
    setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO,
                   (const char *)&timeout, (int)sizeof(timeout)) != 0) {
    cnet_set_error("Cannot set socket timeout (Winsock error %d)",
                       WSAGetLastError());
    return CNET_ERROR;
  }
#else
  struct timeval timeout;

  timeout.tv_sec = timeout_ms / 1000;
  timeout.tv_usec = (timeout_ms % 1000) * 1000;
  if (setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO,
                   &timeout, sizeof(timeout)) != 0 ||
    setsockopt(socket, SOL_SOCKET, SO_SNDTIMEO,
                   &timeout, sizeof(timeout)) != 0) {
    cnet_set_error("Cannot set socket timeout: %s", strerror(errno));
    return CNET_ERROR;
  }
#endif

  return CNET_OK;
}

static int
cnet_socket_set_blocking(cnet_socket socket, int blocking)
{
#ifdef _WIN32
  u_long mode = blocking ? 0UL : 1UL;
  return ioctlsocket(socket, FIONBIO, &mode) == 0 ? CNET_OK : CNET_ERROR;
#else
  int flags = fcntl(socket, F_GETFL, 0);

  if (flags < 0)
    return CNET_ERROR;
  if (blocking)
    flags &= ~O_NONBLOCK;
  else
    flags |= O_NONBLOCK;
  return fcntl(socket, F_SETFL, flags) == 0 ? CNET_OK : CNET_ERROR;
#endif
}

static int
cnet_socket_connect_with_timeout(cnet_socket socket,
                                 const struct sockaddr *address,
                                 socklen_t address_length,
                                 int timeout_ms)
{
  int result;
  int socket_error = 0;
#ifdef _WIN32
  int error_length = (int)sizeof(socket_error);
#else
  socklen_t error_length = (socklen_t)sizeof(socket_error);
#endif
  fd_set write_set;
  fd_set error_set;
  struct timeval timeout;

  if (cnet_socket_set_blocking(socket, 0) != CNET_OK)
    return CNET_ERROR;

  #ifdef _WIN32
  result = connect(socket, address, (int)address_length);
#else
  result = connect(socket, address, address_length);
#endif
  if (result != 0) {
#ifdef _WIN32
    int error = WSAGetLastError();
    if (error != WSAEWOULDBLOCK && error != WSAEINPROGRESS &&
      error != WSAEINVAL)
      goto failed;
#else
    if (errno != EINPROGRESS && errno != EWOULDBLOCK)
      goto failed;
#endif

    FD_ZERO(&write_set);
    FD_ZERO(&error_set);
    FD_SET(socket, &write_set);
    FD_SET(socket, &error_set);
    timeout.tv_sec = timeout_ms / 1000;
    timeout.tv_usec = (timeout_ms % 1000) * 1000;
#ifdef _WIN32
    result = select(0, NULL, &write_set, &error_set, &timeout);
#else
    result = select(socket + 1, NULL, &write_set, &error_set, &timeout);
#endif
    if (result <= 0)
      goto failed;

    if (getsockopt(socket, SOL_SOCKET, SO_ERROR,
                       (char *)&socket_error, &error_length) != 0 ||
      socket_error != 0)
      goto failed;
  }

  if (cnet_socket_set_blocking(socket, 1) != CNET_OK)
    goto failed;
  return CNET_OK;

failed:
  (void)cnet_socket_set_blocking(socket, 1);
#ifdef _WIN32
  cnet_set_error("TCP connection failed (Winsock error %d)", WSAGetLastError());
#else
  if (errno == EINPROGRESS || errno == EWOULDBLOCK)
    cnet_set_error("TCP connection timed out");
  else
    cnet_set_error("TCP connection failed: %s", strerror(errno));
#endif
  return CNET_ERROR;
}

static cnet_socket
cnet_connect_host(const char *host, const char *port, int timeout_ms)
{
  struct addrinfo hints;
  struct addrinfo *addresses = NULL;
  struct addrinfo *address;
  cnet_socket connected = CNET_INVALID_SOCKET;
  int lookup_result;

  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_protocol = IPPROTO_TCP;

  lookup_result = getaddrinfo(host, port, &hints, &addresses);
  if (lookup_result != 0) {
#ifdef _WIN32
    cnet_set_error("DNS lookup failed (Winsock error %d)", WSAGetLastError());
#else
    cnet_set_error("DNS lookup failed: %s", gai_strerror(lookup_result));
#endif
    return CNET_INVALID_SOCKET;
  }

  for (address = addresses; address != NULL; address = address->ai_next) {
    connected = socket(address->ai_family, address->ai_socktype,
                           address->ai_protocol);
    if (connected == CNET_INVALID_SOCKET)
      continue;

    if (cnet_socket_connect_with_timeout(connected, address->ai_addr,
        (socklen_t)address->ai_addrlen, timeout_ms) == CNET_OK) {
      if (cnet_socket_set_timeout(connected, timeout_ms) == CNET_OK)
        break;
    }

    cnet_close_socket(connected);
    connected = CNET_INVALID_SOCKET;
  }

  freeaddrinfo(addresses);
  if (connected == CNET_INVALID_SOCKET && cnet_error_buffer[0] == '\0')
    cnet_set_error("Unable to connect to host");

  return connected;
}

static int
cnet_socket_send_all(cnet_socket socket, const void *data, size_t size)
{
  const unsigned char *cursor = (const unsigned char *)data;

  while (size != 0) {
#ifdef _WIN32
    int amount = size > (size_t)INT_MAX ? INT_MAX : (int)size;
    int written = send(socket, (const char *)cursor, amount, 0);
#else
    ssize_t written = send(socket, cursor, size, MSG_NOSIGNAL);
#endif
    if (written <= 0) {
#ifdef _WIN32
      cnet_set_error("Socket send failed (Winsock error %d)", WSAGetLastError());
#else
      cnet_set_error("Socket send failed: %s", strerror(errno));
#endif
      return CNET_ERROR;
    }
    cursor += (size_t)written;
    size -= (size_t)written;
  }

  return CNET_OK;
}

static int
cnet_ssl_send_all(SSL *ssl, const void *data, size_t size)
{
  const unsigned char *cursor = (const unsigned char *)data;

  while (size != 0) {
    int amount = size > (size_t)INT_MAX ? INT_MAX : (int)size;
    int written = SSL_write(ssl, cursor, amount);

    if (written <= 0) {
      cnet_set_ssl_error("TLS write failed");
      return CNET_ERROR;
    }

    cursor += (size_t)written;
    size -= (size_t)written;
  }

  return CNET_OK;
}

static int
cnet_transport_write(cnet_transport *transport, const void *data, size_t size)
{
  if (transport->ssl != NULL)
    return cnet_ssl_send_all(transport->ssl, data, size);
  return cnet_socket_send_all(transport->socket, data, size);
}

/* Returns bytes read, zero on orderly EOF, and -1 on an I/O error. */
static int
cnet_transport_read(cnet_transport *transport, void *buffer, size_t capacity)
{
  if (transport->ssl != NULL) {
    int amount = capacity > (size_t)INT_MAX ? INT_MAX : (int)capacity;
    int received = SSL_read(transport->ssl, buffer, amount);

    if (received > 0)
      return received;

    if (SSL_get_error(transport->ssl, received) == SSL_ERROR_ZERO_RETURN)
      return 0;

    cnet_set_ssl_error("TLS read failed");
    return CNET_ERROR;
  }

#ifdef _WIN32
  {
    int amount = capacity > (size_t)INT_MAX ? INT_MAX : (int)capacity;
    int received = recv(transport->socket, (char *)buffer, amount, 0);
    if (received == SOCKET_ERROR) {
      cnet_set_error("Socket receive failed (Winsock error %d)", WSAGetLastError());
      return CNET_ERROR;
    }
    return received;
  }
#else
  {
    ssize_t received = recv(transport->socket, buffer, capacity, 0);
    if (received < 0) {
      if (errno == EINTR)
        return cnet_transport_read(transport, buffer, capacity);
      cnet_set_error("Socket receive failed: %s", strerror(errno));
      return CNET_ERROR;
    }
    return (int)received;
  }
#endif
}

static int
cnet_reader_fill(cnet_reader *reader)
{
  int received = cnet_transport_read(&reader->transport,
                                      reader->data, sizeof(reader->data));
  if (received <= 0)
    return received;

  reader->offset = 0;
  reader->length = (size_t)received;
  return received;
}

static int
cnet_reader_read_exact(cnet_reader *reader, void *output, size_t size)
{
  unsigned char *destination = (unsigned char *)output;

  while (size != 0) {
    size_t available;
    size_t amount;

    if (reader->offset == reader->length) {
      int result = cnet_reader_fill(reader);
      if (result <= 0)
        return CNET_ERROR;
    }

    available = reader->length - reader->offset;
    amount = available < size ? available : size;
    memcpy(destination, reader->data + reader->offset, amount);
    reader->offset += amount;
    destination += amount;
    size -= amount;
  }

  return CNET_OK;
}

static int
cnet_reader_read_line(cnet_reader *reader, char *line, size_t capacity)
{
  size_t used = 0;

  if (capacity < 2)
    return CNET_ERROR;

  for (;;) {
    unsigned char character;

    if (reader->offset == reader->length) {
      int result = cnet_reader_fill(reader);
      if (result <= 0)
        return CNET_ERROR;
    }

    character = reader->data[reader->offset++];
    if (character == '\n') {
      if (used == 0 || line[used - 1] != '\r')
        return CNET_ERROR;
      line[used - 1] = '\0';
      return 1;
    }

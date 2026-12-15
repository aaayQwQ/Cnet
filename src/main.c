/*
 * CNet - portable HTTP/1.1 and HTTPS library.
 *
 * Copyright (C) 2026 CNet contributors
 * SPDX-License-Identifier: LGPL-3.0-or-later
 *
 * CNet deliberately keeps its public ABI independent from language runtimes.
 * Applications in other languages can call this library through their FFI.
 */

#if defined(_WIN32)
# if !defined(_WIN32_WINNT) || _WIN32_WINNT < 0x0600
#  undef _WIN32_WINNT
#  define _WIN32_WINNT 0x0600
# endif
#else
# define _POSIX_C_SOURCE 200809L
#endif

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
  return ioctlsocket(socket, (long)FIONBIO, &mode) == 0 ? CNET_OK : CNET_ERROR;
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

    if (character == '\0' || used + 1 >= capacity)
      return CNET_ERROR;

    line[used++] = (char)character;
  }
}

static int
cnet_parse_size(const char *text, size_t *value)
{
  size_t result = 0;
  const unsigned char *cursor = (const unsigned char *)text;

  if (text == NULL || *text == '\0')
    return CNET_ERROR;

  while (*cursor != '\0') {
    unsigned int digit;
    if (*cursor < '0' || *cursor > '9')
      return CNET_ERROR;
    digit = (unsigned int)(*cursor - '0');
    if (result > (SIZE_MAX - digit) / 10)
      return CNET_ERROR;
    result = result * 10 + digit;
    cursor++;
  }

  *value = result;
  return CNET_OK;
}

static int
cnet_parse_chunk_size(const char *line, size_t *value)
{
  const char *cursor = line;
  size_t result = 0;
  size_t digits = 0;

  while (*cursor != '\0' && *cursor != ';') {
    unsigned int digit;
    unsigned char character = (unsigned char)*cursor++;

    if (character >= '0' && character <= '9')
      digit = (unsigned int)(character - '0');
    else if (character >= 'a' && character <= 'f')
      digit = (unsigned int)(character - 'a' + 10);
    else if (character >= 'A' && character <= 'F')
      digit = (unsigned int)(character - 'A' + 10);
    else
      return CNET_ERROR;

    if (result > (SIZE_MAX - digit) / 16)
      return CNET_ERROR;
    result = result * 16 + digit;
    digits++;
  }

  if (digits == 0)
    return CNET_ERROR;

  *value = result;
  return CNET_OK;
}

static int
cnet_read_body_length(cnet_reader *reader, cnet_buffer *body,
                       size_t content_length, size_t maximum)
{
  unsigned char block[8192];
  size_t remaining = content_length;

  if (content_length > maximum)
    return CNET_ERROR;

  while (remaining != 0) {
    size_t amount = remaining < sizeof(block) ? remaining : sizeof(block);
    if (cnet_reader_read_exact(reader, block, amount) != CNET_OK)
      return CNET_ERROR;
    if (cnet_buffer_append(body, block, amount, maximum) != CNET_OK)
      return CNET_ERROR;
    remaining -= amount;
  }

  return CNET_OK;
}

static int
cnet_read_body_chunked(cnet_reader *reader, cnet_buffer *body, size_t maximum)
{
  char line[256];
  size_t trailer_bytes = 0;

  for (;;) {
    size_t chunk_size;
    char ending[2];

    if (cnet_reader_read_line(reader, line, sizeof(line)) != 1 ||
      cnet_parse_chunk_size(line, &chunk_size) != CNET_OK)
      return CNET_ERROR;

    if (chunk_size == 0) {
      do {
        if (cnet_reader_read_line(reader, line, sizeof(line)) != 1)
          return CNET_ERROR;
        trailer_bytes += strlen(line) + 2;
        if (trailer_bytes > CNET_MAX_HEADER_SIZE)
          return CNET_ERROR;
      } while (line[0] != '\0');
      return CNET_OK;
    }

    if (chunk_size > maximum - body->length)
      return CNET_ERROR;

    {
      unsigned char block[8192];
      size_t remaining = chunk_size;
      while (remaining != 0) {
        size_t amount = remaining < sizeof(block) ?
                remaining : sizeof(block);
        if (cnet_reader_read_exact(reader, block, amount) != CNET_OK ||
          cnet_buffer_append(body, block, amount, maximum) != CNET_OK)
          return CNET_ERROR;
        remaining -= amount;
      }
    }

    if (cnet_reader_read_exact(reader, ending, sizeof(ending)) != CNET_OK ||
      ending[0] != '\r' || ending[1] != '\n')
      return CNET_ERROR;
  }
}

static int
cnet_read_body_until_eof(cnet_reader *reader, cnet_buffer *body, size_t maximum)
{
  unsigned char block[8192];

  for (;;) {
    int received;

    if (reader->offset < reader->length) {
      size_t available = reader->length - reader->offset;
      if (cnet_buffer_append(body, reader->data + reader->offset,
                                   available, maximum) != CNET_OK)
        return CNET_ERROR;
      reader->offset = reader->length;
    }

    received = cnet_transport_read(&reader->transport, block, sizeof(block));
    if (received == 0)
      return CNET_OK;
    if (received < 0)
      return CNET_ERROR;
    if (cnet_buffer_append(body, block, (size_t)received, maximum) != CNET_OK)
      return CNET_ERROR;
  }
}

static int
cnet_parse_http_headers(cnet_reader *reader, int *status,
            cnet_headers *headers, size_t *content_length,
            int *has_content_length, int *chunked,
            size_t *header_bytes, int is_response)
{
  char line[CNET_MAX_HEADER_LINE];
  size_t total = 0;

  if (cnet_reader_read_line(reader, line, sizeof(line)) != 1)
    return CNET_ERROR;
  total += strlen(line) + 2;

  if (is_response) {
    int parsed_status = 0;
    if (sscanf(line, "HTTP/%*u.%*u %d", &parsed_status) != 1 ||
      parsed_status < 100 || parsed_status > 599)
      return CNET_ERROR;
    *status = parsed_status;
  } else {
    /* The request line is parsed by the caller. */
    (void)status;
  }

  for (;;) {
    char *colon;
    char *value;
    size_t value_length;

    if (cnet_reader_read_line(reader, line, sizeof(line)) != 1)
      return CNET_ERROR;
    total += strlen(line) + 2;
    if (total > CNET_MAX_HEADER_SIZE)
      return CNET_ERROR;
    if (line[0] == '\0')
      break;

    colon = strchr(line, ':');
    if (colon == NULL)
      return CNET_ERROR;
    *colon = '\0';
    if (!cnet_valid_header_name(line))
      return CNET_ERROR;

    value = colon + 1;
    while (*value == ' ' || *value == '\t')
      value++;
    value_length = strlen(value);
    while (value_length != 0 &&
               (value[value_length - 1] == ' ' ||
        value[value_length - 1] == '\t'))
      value[--value_length] = '\0';
    if (!cnet_valid_header_value(value))
      return CNET_ERROR;

    if (cnet_ascii_case_equal(line, "Content-Length")) {
      size_t parsed_length;
      if (cnet_parse_size(value, &parsed_length) != CNET_OK)
        return CNET_ERROR;
      if (*has_content_length && *content_length != parsed_length)
        return CNET_ERROR;
      *content_length = parsed_length;
      *has_content_length = 1;
    } else if (cnet_ascii_case_equal(line, "Transfer-Encoding")) {
      if (*chunked || !cnet_ascii_case_equal(value, "chunked"))
        return CNET_ERROR;
      *chunked = 1;
    }

    if (cnet_headers_add(headers, line, value) != CNET_OK)
      return CNET_ERROR;
  }

  if (*chunked && *has_content_length)
    return CNET_ERROR;

  *header_bytes = total;
  return CNET_OK;
}

static int
cnet_read_http_body(cnet_reader *reader, cnet_buffer *body,
          size_t content_length, int has_content_length,
          int chunked, size_t maximum, int no_body)
{
  if (no_body)
    return CNET_OK;
  if (chunked)
    return cnet_read_body_chunked(reader, body, maximum);
  if (has_content_length)
    return cnet_read_body_length(reader, body, content_length, maximum);
  return cnet_read_body_until_eof(reader, body, maximum);
}

static void
cnet_response_reset(cnet_response *response)
{
  free(response->body);
  response->body = NULL;
  response->body_size = 0;
  cnet_headers_clear(&response->headers);
}

static int
cnet_response_assign_body(cnet_response *response, cnet_buffer *body)
{
  if (body->data == NULL) {
    body->data = (char *)calloc(1, 1);
    if (body->data == NULL)
      return CNET_ERROR;
  }

  response->body = body->data;
  response->body_size = body->length;
  body->data = NULL;
  body->length = 0;
  body->capacity = 0;
  return CNET_OK;
}

static int
cnet_valid_url_host(const char *host)
{
  const unsigned char *cursor = (const unsigned char *)host;
  struct in6_addr ipv6;
  int has_colon = 0;

  while (*cursor != '\0') {
    if (*cursor == ':')
      has_colon = 1;
    if (*cursor <= 0x20 || *cursor >= 0x7f || *cursor == '/' ||
      *cursor == '?' || *cursor == '#' || *cursor == '@' ||
      *cursor == '[' || *cursor == ']')
      return 0;
    if (!has_colon && !(isalnum(*cursor) || *cursor == '-' ||
              *cursor == '.' || *cursor == '_'))
      return 0;
    cursor++;
  }

  if (has_colon) {
#ifdef _WIN32
    if (InetPtonA(AF_INET6, host, &ipv6) != 1)
      return 0;
#else
    if (inet_pton(AF_INET6, host, &ipv6) != 1)
      return 0;
#endif
  }
  return 1;
}

static int
cnet_url_parse(const char *text, cnet_url *url)
{
  const char *authority;
  const char *authority_end;
  const char *host_start;
  const char *host_end;
  const char *cursor;
  const char *path_start;
  size_t host_length;
  size_t target_length;
  unsigned long port_number;
  char port_text[8];

  if (text == NULL || url == NULL || strlen(text) >= CNET_MAX_URL_SIZE)
    return CNET_ERROR;

  memset(url, 0, sizeof(*url));
  if (strncmp(text, "http://", 7) == 0) {
    url->secure = 0;
    authority = text + 7;
    strcpy(url->port, "80");
  } else if (strncmp(text, "https://", 8) == 0) {
    url->secure = 1;
    authority = text + 8;
    strcpy(url->port, "443");
  } else {
    cnet_set_error("URL scheme must be http or https");
    return CNET_ERROR;
  }

  authority_end = authority + strcspn(authority, "/?#");
  if (authority == authority_end || memchr(authority, '@',
      (size_t)(authority_end - authority)) != NULL)
    return CNET_ERROR;

  if (*authority == '[') {
    host_start = authority + 1;
    host_end = memchr(host_start, ']', (size_t)(authority_end - host_start));
    if (host_end == NULL)
      return CNET_ERROR;
    cursor = host_end + 1;
    if (cursor < authority_end && *cursor != ':')
      return CNET_ERROR;
  } else {
    host_start = authority;
    host_end = authority_end;
    cursor = memchr(host_start, ':', (size_t)(authority_end - host_start));
    if (cursor != NULL)
      host_end = cursor;
    cursor = host_end;
  }

  host_length = (size_t)(host_end - host_start);
  if (host_length == 0 || host_length >= sizeof(url->host))
    return CNET_ERROR;
  memcpy(url->host, host_start, host_length);
  url->host[host_length] = '\0';

  if (cursor < authority_end && *cursor == ':') {
    const char *port_start = cursor + 1;
    size_t port_length = (size_t)(authority_end - port_start);
    char *end;

    if (port_length == 0 || port_length >= sizeof(port_text))
      return CNET_ERROR;
    memcpy(port_text, port_start, port_length);
    port_text[port_length] = '\0';
    {
      size_t port_index;
      for (port_index = 0; port_index < port_length; port_index++) {
        if (!isdigit((unsigned char)port_text[port_index]))
          return CNET_ERROR;
      }
    }
    errno = 0;
    port_number = strtoul(port_text, &end, 10);
    if (errno != 0 || *end != '\0' || port_number == 0 ||
      port_number > 65535)
      return CNET_ERROR;
    (void)snprintf(url->port, sizeof(url->port), "%lu", port_number);
  } else if (cursor != authority_end) {
    return CNET_ERROR;
  }

  if (!cnet_valid_url_host(url->host))
    return CNET_ERROR;

  if (url->secure && strcmp(url->port, "443") != 0)
    (void)snprintf(url->host_header, sizeof(url->host_header),
                       "%s:%s", url->host, url->port);
  else if (!url->secure && strcmp(url->port, "80") != 0)
    (void)snprintf(url->host_header, sizeof(url->host_header),
                       "%s:%s", url->host, url->port);
  else
    (void)snprintf(url->host_header, sizeof(url->host_header), "%s", url->host);

  if (strchr(url->host, ':') != NULL) {
    size_t host_header_length = strlen(url->host);
    size_t port_length = strlen(url->port);
    int include_port = (url->secure && strcmp(url->port, "443") != 0) ||
                           (!url->secure && strcmp(url->port, "80") != 0);
    size_t required = host_header_length + 2 +
                          (include_port ? port_length + 1 : 0);

    if (required >= sizeof(url->host_header))
      return CNET_ERROR;
    url->host_header[0] = '[';
    memcpy(url->host_header + 1, url->host, host_header_length);
    url->host_header[host_header_length + 1] = ']';
    if (include_port) {
      url->host_header[host_header_length + 2] = ':';
      memcpy(url->host_header + host_header_length + 3,
                   url->port, port_length);
      url->host_header[required] = '\0';
    } else {
      url->host_header[required] = '\0';
    }
  }

  path_start = authority_end;
  if (*path_start == '\0' || *path_start == '#') {
    strcpy(url->target, "/");
  } else if (*path_start == '?') {
    (void)snprintf(url->target, sizeof(url->target), "/%s", path_start);
  } else {
    target_length = strcspn(path_start, "#");
    if (target_length >= sizeof(url->target))
      return CNET_ERROR;
    memcpy(url->target, path_start, target_length);
    url->target[target_length] = '\0';
  }

  {
    const unsigned char *target_cursor =
      (const unsigned char *)url->target;
    while (*target_cursor != '\0') {
      if (*target_cursor <= 0x20 || *target_cursor == 0x7f)
        return CNET_ERROR;
      target_cursor++;
    }
  }
  return CNET_OK;
}

static int
cnet_ssl_attach(SSL *ssl, cnet_socket socket)
{
  /* OpenSSL's public SSL_set_fd API uses int even on Windows. */
  if (SSL_set_fd(ssl, (int)(uintptr_t)socket) != 1) {
    cnet_set_ssl_error("Cannot attach socket to TLS connection");
    return CNET_ERROR;
  }
  return CNET_OK;
}

static int
cnet_tls_client_create(cnet_socket socket, const char *host,
                       int timeout_ms, SSL_CTX **context_out, SSL **ssl_out)
{
  SSL_CTX *context;
  SSL *ssl;
  struct in_addr ipv4;
  struct in6_addr ipv6;
  X509_VERIFY_PARAM *parameters;

  (void)timeout_ms;
  context = SSL_CTX_new(TLS_client_method());
  if (context == NULL) {
    cnet_set_ssl_error("Cannot create TLS client context");
    return CNET_ERROR;
  }

  SSL_CTX_set_min_proto_version(context, TLS1_2_VERSION);
  SSL_CTX_set_verify(context, SSL_VERIFY_PEER, NULL);
  if (SSL_CTX_set_default_verify_paths(context) != 1) {
    cnet_set_ssl_error("Cannot load trusted CA certificates");
    SSL_CTX_free(context);
    return CNET_ERROR;
  }

  ssl = SSL_new(context);
  if (ssl == NULL) {
    cnet_set_ssl_error("Cannot create TLS session");
    SSL_CTX_free(context);
    return CNET_ERROR;
  }

  parameters = SSL_get0_param(ssl);
  if (inet_pton(AF_INET, host, &ipv4) == 1 ||
    inet_pton(AF_INET6, host, &ipv6) == 1) {
    if (X509_VERIFY_PARAM_set1_ip_asc(parameters, host) != 1) {
      cnet_set_ssl_error("Cannot configure TLS IP verification");
      SSL_free(ssl);
      SSL_CTX_free(context);
      return CNET_ERROR;
    }
  } else {
    if (SSL_set_tlsext_host_name(ssl, host) != 1 ||
      X509_VERIFY_PARAM_set1_host(parameters, host, 0) != 1) {
      cnet_set_ssl_error("Cannot configure TLS hostname verification");
      SSL_free(ssl);
      SSL_CTX_free(context);
      return CNET_ERROR;
    }
  }

  if (cnet_ssl_attach(ssl, socket) != CNET_OK || SSL_connect(ssl) != 1) {
    if (ERR_peek_error() != 0)
      cnet_set_ssl_error("TLS handshake or certificate verification failed");
    else
      cnet_set_error("TLS handshake failed");
    SSL_free(ssl);
    SSL_CTX_free(context);
    return CNET_ERROR;
  }

  *context_out = context;
  *ssl_out = ssl;
  return CNET_OK;
}

static int
cnet_method_valid(const char *method)
{
  size_t length;
  size_t index;

  if (method == NULL)
    return 0;
  length = strlen(method);
  if (length == 0 || length >= sizeof(((cnet_request *)0)->method))
    return 0;
  for (index = 0; index < length; index++) {
    if (!cnet_is_token_char((unsigned char)method[index]))
      return 0;
  }
  return 1;
}

static int
cnet_send_request(cnet_transport *transport, const char *method,
                  const cnet_url *url, const cnet_header *headers,
                  size_t header_count, const void *body, size_t body_size)
{
  cnet_buffer request_headers = {0};
  char line[CNET_MAX_HEADER_LINE + 256];
  size_t index;
  int length;
  int result = CNET_ERROR;

  length = snprintf(line, sizeof(line),
    "%s %s HTTP/1.1\r\n"
    "Host: %s\r\n"
    "User-Agent: CNet/%s\r\n"
    "Accept: */*\r\n"
    "Connection: close\r\n"
    "Content-Length: %zu\r\n",
    method, url->target, url->host_header, CNET_VERSION, body_size);
  if (length < 0 || (size_t)length >= sizeof(line) ||
    cnet_buffer_append(&request_headers, line, (size_t)length,
                           CNET_MAX_HEADER_SIZE) != CNET_OK)
    goto done;

  for (index = 0; index < header_count; index++) {
    const char *name = headers[index].name;
    const char *value = headers[index].value;

    if (!cnet_valid_header_name(name) || !cnet_valid_header_value(value) ||
      cnet_ascii_case_equal(name, "Host") ||
      cnet_ascii_case_equal(name, "Connection") ||
      cnet_ascii_case_equal(name, "Content-Length") ||
      cnet_ascii_case_equal(name, "Transfer-Encoding")) {
      cnet_set_error("Invalid or reserved HTTP request header");
      goto done;
    }

    length = snprintf(line, sizeof(line), "%s: %s\r\n", name, value);
    if (length < 0 || (size_t)length >= sizeof(line) ||
      cnet_buffer_append(&request_headers, line, (size_t)length,
                               CNET_MAX_HEADER_SIZE) != CNET_OK)
      goto done;
  }

  if (cnet_buffer_append(&request_headers, "\r\n", 2,
                           CNET_MAX_HEADER_SIZE) != CNET_OK)
    goto done;
  if (cnet_transport_write(transport, request_headers.data,
                             request_headers.length) != CNET_OK)
    goto done;
  if (body_size != 0 &&
    cnet_transport_write(transport, body, body_size) != CNET_OK)
    goto done;
  result = CNET_OK;

done:
  cnet_buffer_clear(&request_headers);
  return result;
}

static int
cnet_client_read_response(cnet_transport *transport, const char *method,
                          cnet_response **response_out)
{
  cnet_reader reader;
  cnet_response *response;
  cnet_buffer body = {0};
  size_t content_length = 0;
  size_t header_bytes = 0;
  int has_content_length = 0;
  int chunked = 0;
  int status = 0;
  int no_body;
  int result = CNET_ERROR;

  memset(&reader, 0, sizeof(reader));
  reader.transport = *transport;
  response = (cnet_response *)calloc(1, sizeof(*response));
  if (response == NULL)
    return CNET_ERROR;

  /* Ignore interim responses such as 100 Continue and 103 Early Hints. */
  do {
    cnet_headers_clear(&response->headers);
    content_length = 0;
    has_content_length = 0;
    chunked = 0;
    if (cnet_parse_http_headers(&reader, &status, &response->headers,
        &content_length, &has_content_length, &chunked,
        &header_bytes, 1) != CNET_OK)
      goto done;
  } while (status >= 100 && status < 200 && status != 101);

  response->status = status;
  no_body = cnet_ascii_case_equal(method, "HEAD") || status == 204 ||
              status == 205 || status == 304 ||
              (status >= 100 && status < 200);

  if (cnet_read_http_body(&reader, &body, content_length,
      has_content_length, chunked, CNET_MAX_BODY_SIZE, no_body) != CNET_OK)
    goto done;
  if (cnet_response_assign_body(response, &body) != CNET_OK)
    goto done;

  *response_out = response;
  response = NULL;
  result = CNET_OK;

done:
  (void)header_bytes;
  cnet_buffer_clear(&body);
  if (response != NULL) {
    cnet_response_reset(response);
    free(response);
  }
  if (result != CNET_OK && cnet_error_buffer[0] == '\0')
    cnet_set_error("Malformed or incomplete HTTP response");
  return result;
}

int CNET_CALL
cnet_request_send_ex(const char *method, const char *url_text,
                     const cnet_header *headers, size_t header_count,
                     const void *body, size_t body_size, int timeout_ms,
                     cnet_response **response_out)
{
  cnet_url url;
  cnet_socket socket = CNET_INVALID_SOCKET;
  SSL_CTX *context = NULL;
  SSL *ssl = NULL;
  cnet_transport transport;
  int result = CNET_ERROR;

  cnet_error_buffer[0] = '\0';
  if (response_out == NULL || url_text == NULL ||
    !cnet_method_valid(method) || (body == NULL && body_size != 0) ||
    (headers == NULL && header_count != 0) ||
    header_count > CNET_MAX_HEADERS) {
    cnet_set_error("Invalid HTTP request arguments");
    return CNET_ERROR;
  }
  *response_out = NULL;

  {
    size_t index;
    for (index = 0; index < header_count; index++) {
      const char *name = headers[index].name;
      const char *value = headers[index].value;
      if (!cnet_valid_header_name(name) ||
        !cnet_valid_header_value(value) ||
        cnet_ascii_case_equal(name, "Host") ||
        cnet_ascii_case_equal(name, "Connection") ||
        cnet_ascii_case_equal(name, "Content-Length") ||
        cnet_ascii_case_equal(name, "Transfer-Encoding")) {
        cnet_set_error("Invalid or reserved HTTP request header");
        return CNET_ERROR;
      }
    }
  }

  if (body_size > CNET_MAX_BODY_SIZE) {
    cnet_set_error("HTTP request body exceeds the 32 MiB limit");
    return CNET_ERROR;
  }
  if (timeout_ms <= 0)
    timeout_ms = CNET_DEFAULT_TIMEOUT_MS;
  if (cnet_url_parse(url_text, &url) != CNET_OK) {
    cnet_set_error("Invalid HTTP or HTTPS URL");
    return CNET_ERROR;
  }

  socket = cnet_connect_host(url.host, url.port, timeout_ms);
  if (socket == CNET_INVALID_SOCKET)
    goto done;

  if (url.secure && cnet_tls_client_create(socket, url.host, timeout_ms,
      &context, &ssl) != CNET_OK)
    goto done;

  transport.socket = socket;
  transport.ssl = ssl;
  if (cnet_send_request(&transport, method, &url, headers, header_count,
                          body, body_size) != CNET_OK)
    goto done;

  result = cnet_client_read_response(&transport, method, response_out);

done:
  if (ssl != NULL) {
    (void)SSL_shutdown(ssl);
    SSL_free(ssl);
  }
  if (context != NULL)
    SSL_CTX_free(context);
  if (socket != CNET_INVALID_SOCKET)
    cnet_close_socket(socket);
  return result;
}

int CNET_CALL
cnet_request_send(const char *method, const char *url,
                  const char *content_type, const void *body,
                  size_t body_size, int timeout_ms,
                  cnet_response **response_out)
{
  cnet_header header;

  if (content_type == NULL)
    return cnet_request_send_ex(method, url, NULL, 0, body, body_size,
                  timeout_ms, response_out);

  header.name = "Content-Type";
  header.value = content_type;
  return cnet_request_send_ex(method, url, &header, 1, body, body_size,
                timeout_ms, response_out);
}

int CNET_CALL
cnet_get(const char *url, int timeout_ms, cnet_response **response_out)
{
  return cnet_request_send("GET", url, NULL, NULL, 0,
                             timeout_ms, response_out);
}

int CNET_CALL
cnet_post(const char *url, const char *content_type, const void *body,
          size_t body_size, int timeout_ms, cnet_response **response_out)
{
  return cnet_request_send("POST", url, content_type, body, body_size,
                             timeout_ms, response_out);
}

int CNET_CALL
cnet_response_status(const cnet_response *response)
{
  return response != NULL ? response->status : 0;
}

const void *CNET_CALL
cnet_response_body(const cnet_response *response, size_t *size)
{
  if (size != NULL)
    *size = response != NULL ? response->body_size : 0;
  return response != NULL ? response->body : NULL;
}

const char *CNET_CALL
cnet_response_header(const cnet_response *response, const char *name)
{
  return response != NULL ? cnet_headers_get(&response->headers, name) : NULL;
}

void CNET_CALL
cnet_response_free(cnet_response *response)
{
  if (response == NULL)
    return;
  cnet_response_reset(response);
  free(response);
}

const char *CNET_CALL
cnet_request_method(const cnet_request *request)
{
  return request != NULL ? request->method : NULL;
}

const char *CNET_CALL
cnet_request_target(const cnet_request *request)
{
  return request != NULL ? request->target : NULL;
}

const void *CNET_CALL
cnet_request_body(const cnet_request *request, size_t *size)
{
  if (size != NULL)
    *size = request != NULL ? request->body_size : 0;
  return request != NULL ? request->body : NULL;
}

const char *CNET_CALL
cnet_request_header(const cnet_request *request, const char *name)
{
  return request != NULL ? cnet_headers_get(&request->headers, name) : NULL;
}

int CNET_CALL
cnet_response_set_status(cnet_response *response, int status)
{
  if (response == NULL || status < 200 || status > 599)
    return CNET_ERROR;
  response->status = status;
  return CNET_OK;
}

int CNET_CALL
cnet_response_set_header(cnet_response *response,
                         const char *name, const char *value)
{
  if (response == NULL || !cnet_valid_header_name(name) ||
    !cnet_valid_header_value(value) ||
    cnet_ascii_case_equal(name, "Content-Length") ||
    cnet_ascii_case_equal(name, "Transfer-Encoding") ||
    cnet_ascii_case_equal(name, "Connection")) {
    cnet_set_error("Invalid or reserved HTTP response header");
    return CNET_ERROR;
  }

  return cnet_headers_add(&response->headers, name, value);
}

int CNET_CALL
cnet_response_set_body(cnet_response *response, const void *body, size_t size)
{
  char *replacement;

  if (response == NULL || (body == NULL && size != 0) ||
    size > CNET_MAX_BODY_SIZE)
    return CNET_ERROR;

  replacement = (char *)malloc(size + 1);
  if (replacement == NULL) {
    cnet_set_error("Out of memory while setting HTTP response body");
    return CNET_ERROR;
  }
  if (size != 0)
    memcpy(replacement, body, size);
  replacement[size] = '\0';

  free(response->body);
  response->body = replacement;
  response->body_size = size;
  return CNET_OK;
}

static int
cnet_server_read_request(cnet_transport *transport, cnet_request *request,
                         size_t maximum_body)
{
  cnet_reader reader;
  cnet_buffer body = {0};
  char line[CNET_MAX_HEADER_LINE];
  size_t content_length = 0;
  size_t header_bytes = 0;
  int has_content_length = 0;
  int chunked = 0;
  int host_header_count = 0;
  int result = CNET_ERROR;
  char *method_end;
  char *target_end;

  memset(&reader, 0, sizeof(reader));
  reader.transport = *transport;

  if (cnet_reader_read_line(&reader, line, sizeof(line)) != 1)
    goto done;
  header_bytes = strlen(line) + 2;
  method_end = strchr(line, ' ');
  if (method_end == NULL)
    goto done;
  *method_end++ = '\0';
  target_end = strchr(method_end, ' ');
  if (target_end == NULL)
    goto done;
  *target_end++ = '\0';

  if (!cnet_method_valid(line) || *method_end == '\0' ||
    strlen(method_end) >= sizeof(request->target) ||
    strlen(target_end) >= sizeof(request->version) ||
    (strcmp(target_end, "HTTP/1.1") != 0 &&
         strcmp(target_end, "HTTP/1.0") != 0))
    goto done;
  strcpy(request->method, line);
  strcpy(request->target, method_end);
  strcpy(request->version, target_end);
  {
    const unsigned char *target_cursor =
      (const unsigned char *)request->target;
    while (*target_cursor != '\0') {
      if (*target_cursor <= 0x20 || *target_cursor == 0x7f)
        goto done;
      target_cursor++;
    }
  }

  for (;;) {
    char *colon;
    char *value;
    size_t value_length;

    if (cnet_reader_read_line(&reader, line, sizeof(line)) != 1)
      goto done;
    header_bytes += strlen(line) + 2;
    if (header_bytes > CNET_MAX_HEADER_SIZE)
      goto done;
    if (line[0] == '\0')
      break;

    colon = strchr(line, ':');
    if (colon == NULL)
      goto done;
    *colon = '\0';
    if (!cnet_valid_header_name(line))
      goto done;

    value = colon + 1;
    while (*value == ' ' || *value == '\t')
      value++;
    value_length = strlen(value);
    while (value_length != 0 &&
               (value[value_length - 1] == ' ' ||
        value[value_length - 1] == '\t'))
      value[--value_length] = '\0';
    if (!cnet_valid_header_value(value))
      goto done;

    if (cnet_ascii_case_equal(line, "Host")) {
      host_header_count++;
      if (host_header_count != 1 || value[0] == '\0')
        goto done;
    } else if (cnet_ascii_case_equal(line, "Content-Length")) {
      size_t parsed_length;
      if (cnet_parse_size(value, &parsed_length) != CNET_OK ||
        (has_content_length && content_length != parsed_length))
        goto done;
      content_length = parsed_length;
      has_content_length = 1;
    } else if (cnet_ascii_case_equal(line, "Transfer-Encoding")) {
      if (chunked || !cnet_ascii_case_equal(value, "chunked"))
        goto done;
      chunked = 1;
    }

    if (cnet_headers_add(&request->headers, line, value) != CNET_OK)
      goto done;
  }

  if ((chunked && has_content_length) || content_length > maximum_body ||
    (strcmp(request->version, "HTTP/1.1") == 0 && host_header_count != 1))
    goto done;

  if ((has_content_length || chunked) &&
    cnet_read_http_body(&reader, &body, content_length,
      has_content_length, chunked, maximum_body, 0) != CNET_OK)
    goto done;

  if (body.data == NULL) {
    body.data = (char *)calloc(1, 1);
    if (body.data == NULL)
      goto done;
  }
  request->body = body.data;
  request->body_size = body.length;
  body.data = NULL;
  result = CNET_OK;

done:
  cnet_buffer_clear(&body);
  if (result != CNET_OK)
    cnet_set_error("Malformed or oversized HTTP request");
  return result;
}

static const char *
cnet_reason_phrase(int status)
{
  switch (status) {
  case 200: return "OK";
  case 201: return "Created";
  case 202: return "Accepted";
  case 204: return "No Content";
  case 301: return "Moved Permanently";
  case 302: return "Found";
  case 304: return "Not Modified";
  case 400: return "Bad Request";
  case 401: return "Unauthorized";
  case 403: return "Forbidden";
  case 404: return "Not Found";
  case 405: return "Method Not Allowed";
  case 408: return "Request Timeout";
  case 413: return "Content Too Large";
  case 415: return "Unsupported Media Type";
  case 429: return "Too Many Requests";
  case 500: return "Internal Server Error";
  case 501: return "Not Implemented";
  case 502: return "Bad Gateway";
  case 503: return "Service Unavailable";
  case 504: return "Gateway Timeout";
  default: return "Response";
  }
}

static int
cnet_server_send_response(cnet_transport *transport,
                          const cnet_response *response, int head_request)
{
  cnet_buffer headers = {0};
  char line[CNET_MAX_HEADER_LINE + 256];
  size_t index;
  int length;
  size_t wire_body_size = (response->status == 204 ||
                             response->status == 205 ||
                             response->status == 304 || head_request) ?
              0 : response->body_size;
  size_t framing_length = response->status == 205 ? 0 : response->body_size;
  int result = CNET_ERROR;

  if (response->status == 204) {
    length = snprintf(line, sizeof(line),
      "HTTP/1.1 %d %s\r\n"
      "Server: CNet/%s\r\n"
      "Connection: close\r\n",
      response->status, cnet_reason_phrase(response->status), CNET_VERSION);
  } else {
    length = snprintf(line, sizeof(line),
      "HTTP/1.1 %d %s\r\n"
      "Server: CNet/%s\r\n"
      "Content-Length: %zu\r\n"
      "Connection: close\r\n",
      response->status, cnet_reason_phrase(response->status),
      CNET_VERSION, framing_length);
  }
  if (length < 0 || (size_t)length >= sizeof(line) ||
    cnet_buffer_append(&headers, line, (size_t)length,
                           CNET_MAX_HEADER_SIZE) != CNET_OK)
    goto done;

  for (index = 0; index < response->headers.count; index++) {
    const cnet_header_item *header = &response->headers.items[index];
    length = snprintf(line, sizeof(line), "%s: %s\r\n",
                          header->name, header->value);
    if (length < 0 || (size_t)length >= sizeof(line) ||
      cnet_buffer_append(&headers, line, (size_t)length,
                               CNET_MAX_HEADER_SIZE) != CNET_OK)
      goto done;
  }

  if (cnet_buffer_append(&headers, "\r\n", 2,
                           CNET_MAX_HEADER_SIZE) != CNET_OK)
    goto done;
  if (cnet_transport_write(transport, headers.data, headers.length) != CNET_OK)
    goto done;
  if (wire_body_size != 0 &&
    cnet_transport_write(transport, response->body,
                             wire_body_size) != CNET_OK)
    goto done;
  result = CNET_OK;

done:
  cnet_buffer_clear(&headers);
  return result;
}

static void
cnet_server_worker_finished(cnet_server *server)
{
  cnet_mutex_lock(&server->worker_mutex);
  if (server->active_workers != 0)
    server->active_workers--;
  if (server->active_workers == 0)
    cnet_condition_broadcast(&server->worker_condition);
  cnet_mutex_unlock(&server->worker_mutex);
}

static void
cnet_handle_client(cnet_server *server, cnet_socket client)
{
  cnet_transport transport;
  cnet_request request;
  cnet_response *response = NULL;
  SSL *ssl = NULL;

  memset(&request, 0, sizeof(request));
  transport.socket = client;
  transport.ssl = NULL;
  (void)cnet_socket_set_timeout(client, server->timeout_ms);

  if (server->secure) {
    ssl = SSL_new(server->tls_context);
    if (ssl == NULL || cnet_ssl_attach(ssl, client) != CNET_OK ||
      SSL_accept(ssl) != 1) {
      if (ssl != NULL)
        SSL_free(ssl);
      cnet_close_socket(client);
      return;
    }
    transport.ssl = ssl;
  }

  response = (cnet_response *)calloc(1, sizeof(*response));
  if (response != NULL) {
    response->status = 200;
    if (cnet_server_read_request(&transport, &request,
                                     server->max_body) == CNET_OK) {
      if (server->handler(&request, response, server->userdata) != CNET_OK &&
        response->status < 400)
        response->status = 500;
    } else {
      response->status = 400;
      (void)cnet_response_set_body(response, "Bad Request", 11);
    }
    (void)cnet_server_send_response(&transport, response,
      strcmp(request.method, "HEAD") == 0);
    cnet_response_free(response);
  }

  free(request.body);
  cnet_headers_clear(&request.headers);
  if (ssl != NULL) {
    (void)SSL_shutdown(ssl);
    SSL_free(ssl);
  }
  cnet_close_socket(client);
}

#ifdef _WIN32
static CNET_THREAD_RETURN CNET_THREAD_CALL
cnet_server_worker(void *argument)
#else
static CNET_THREAD_RETURN
cnet_server_worker(void *argument)
#endif
{
  cnet_worker_context *context = (cnet_worker_context *)argument;
  cnet_server *server = context->server;
  cnet_socket client = context->client;

  free(context);
  cnet_handle_client(server, client);
  cnet_server_worker_finished(server);
#ifdef _WIN32
  return 0;
#else
  return NULL;
#endif
}

static int
cnet_server_start_worker(cnet_server *server, cnet_socket client)
{
  cnet_worker_context *context;

  cnet_mutex_lock(&server->worker_mutex);
  if (atomic_load(&server->stopping) ||
    server->active_workers >= CNET_MAX_WORKERS) {
    cnet_mutex_unlock(&server->worker_mutex);
    return CNET_ERROR;
  }
  server->active_workers++;
  cnet_mutex_unlock(&server->worker_mutex);

  context = (cnet_worker_context *)malloc(sizeof(*context));
  if (context == NULL) {
    cnet_server_worker_finished(server);
    return CNET_ERROR;
  }
  context->server = server;
  context->client = client;

#ifdef _WIN32
  {
    HANDLE thread = CreateThread(NULL, 0, cnet_server_worker,
                                     context, 0, NULL);
    if (thread == NULL) {
      free(context);
      cnet_server_worker_finished(server);
      cnet_set_error("Cannot create HTTP worker thread (Windows error %lu)",
                           (unsigned long)GetLastError());
      return CNET_ERROR;
    }
    CloseHandle(thread);
  }
#else
  {
    pthread_t thread;
    int error = pthread_create(&thread, NULL, cnet_server_worker, context);
    if (error != 0) {
      free(context);
      cnet_server_worker_finished(server);
      cnet_set_error("Cannot create HTTP worker thread: %s", strerror(error));
      return CNET_ERROR;
    }
    (void)pthread_detach(thread);
  }
#endif

  return CNET_OK;
}

static void
cnet_server_close_listener(cnet_server *server)
{
  if (!atomic_flag_test_and_set(&server->listener_closed)) {
    (void)shutdown(server->listener,
#ifdef _WIN32
                       SD_BOTH
#else
                       SHUT_RDWR
#endif
    );
    cnet_close_socket(server->listener);
  }
}

cnet_server *CNET_CALL
cnet_server_create(const char *host, unsigned short port, int timeout_ms,
                   size_t max_body, cnet_handler handler, void *userdata)
{
  struct addrinfo hints;
  struct addrinfo *addresses = NULL;
  struct addrinfo *address;
  char port_text[8];
  cnet_socket listener = CNET_INVALID_SOCKET;
  cnet_server *server = NULL;
  int lookup_result;

  cnet_error_buffer[0] = '\0';
  if (handler == NULL) {
    cnet_set_error("HTTP server callback is required");
    return NULL;
  }

  (void)snprintf(port_text, sizeof(port_text), "%u", (unsigned int)port);
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_protocol = IPPROTO_TCP;
  hints.ai_flags = AI_PASSIVE;

  lookup_result = getaddrinfo(host != NULL && *host != '\0' ? host : NULL,
                port_text, &hints, &addresses);
  if (lookup_result != 0) {
    cnet_set_error("Cannot resolve server bind address");
    return NULL;
  }

  for (address = addresses; address != NULL; address = address->ai_next) {
    int reuse = 1;
    listener = socket(address->ai_family, address->ai_socktype,
                          address->ai_protocol);
    if (listener == CNET_INVALID_SOCKET)
      continue;
    (void)setsockopt(listener, SOL_SOCKET, SO_REUSEADDR,
                         (const char *)&reuse, (int)sizeof(reuse));
    #ifdef _WIN32
    if (bind(listener, address->ai_addr, (int)address->ai_addrlen) == 0 &&
#else
    if (bind(listener, address->ai_addr, address->ai_addrlen) == 0 &&
#endif
      listen(listener, CNET_LISTEN_BACKLOG) == 0)
      break;
    cnet_close_socket(listener);
    listener = CNET_INVALID_SOCKET;
  }
  freeaddrinfo(addresses);

  if (listener == CNET_INVALID_SOCKET) {
    cnet_set_error("Cannot bind or listen on the requested address");
    return NULL;
  }

  server = (cnet_server *)calloc(1, sizeof(*server));
  if (server == NULL) {
    cnet_close_socket(listener);
    cnet_set_error("Out of memory while creating HTTP server");
    return NULL;
  }

  server->listener = listener;
  server->timeout_ms = timeout_ms > 0 ? timeout_ms : CNET_DEFAULT_TIMEOUT_MS;
  server->max_body = max_body > 0 && max_body <= CNET_MAX_BODY_SIZE ?
                       max_body : CNET_MAX_BODY_SIZE;
  server->handler = handler;
  server->userdata = userdata;
  atomic_init(&server->stopping, 0);
  atomic_init(&server->listen_started, 0);
  atomic_flag_clear(&server->listener_closed);
  cnet_mutex_init(&server->worker_mutex);
  cnet_condition_init(&server->worker_condition);
  return server;
}

int CNET_CALL
cnet_server_enable_tls(cnet_server *server, const char *certificate_file,
                       const char *private_key_file)
{
  SSL_CTX *context;

  if (server == NULL || certificate_file == NULL || private_key_file == NULL ||
    atomic_load(&server->listen_started))
    return CNET_ERROR;

  context = SSL_CTX_new(TLS_server_method());
  if (context == NULL) {
    cnet_set_ssl_error("Cannot create TLS server context");
    return CNET_ERROR;
  }

  SSL_CTX_set_min_proto_version(context, TLS1_2_VERSION);
  SSL_CTX_set_options(context, SSL_OP_NO_COMPRESSION);
  if (SSL_CTX_use_certificate_chain_file(context, certificate_file) != 1 ||
    SSL_CTX_use_PrivateKey_file(context, private_key_file,
                  SSL_FILETYPE_PEM) != 1 ||
    SSL_CTX_check_private_key(context) != 1) {
    cnet_set_ssl_error("Invalid server certificate or private key");
    SSL_CTX_free(context);
    return CNET_ERROR;
  }

  if (server->tls_context != NULL)
    SSL_CTX_free(server->tls_context);
  server->tls_context = context;
  server->secure = 1;
  return CNET_OK;
}

int CNET_CALL
cnet_server_listen(cnet_server *server)
{
  bool expected = false;

  if (server == NULL ||
    !atomic_compare_exchange_strong(&server->listen_started,
                    &expected, 1)) {
    cnet_set_error("HTTP server is invalid or already listening");
    return CNET_ERROR;
  }

  while (!atomic_load(&server->stopping)) {
    struct sockaddr_storage peer;
#ifdef _WIN32
    int peer_length = (int)sizeof(peer);
#else
    socklen_t peer_length = (socklen_t)sizeof(peer);
#endif
    cnet_socket client = accept(server->listener,
                  (struct sockaddr *)&peer, &peer_length);
    if (client == CNET_INVALID_SOCKET) {
      if (atomic_load(&server->stopping))
        break;
#ifdef _WIN32
      cnet_set_error("HTTP accept failed (Winsock error %d)", WSAGetLastError());
#else
      if (errno == EINTR)
        continue;
      cnet_set_error("HTTP accept failed: %s", strerror(errno));
#endif
      return CNET_ERROR;
    }

    if (atomic_load(&server->stopping) ||
      cnet_server_start_worker(server, client) != CNET_OK) {
      cnet_close_socket(client);
    }
  }

  return CNET_OK;
}

void CNET_CALL
cnet_server_stop(cnet_server *server)
{
  if (server == NULL)
    return;
  atomic_store(&server->stopping, 1);
  cnet_server_close_listener(server);
}

void CNET_CALL
cnet_server_free(cnet_server *server)
{
  if (server == NULL)
    return;

  cnet_server_stop(server);
  cnet_mutex_lock(&server->worker_mutex);
  while (server->active_workers != 0)
    cnet_condition_wait(&server->worker_condition, &server->worker_mutex);
  cnet_mutex_unlock(&server->worker_mutex);

  if (server->tls_context != NULL)
    SSL_CTX_free(server->tls_context);
  cnet_condition_destroy(&server->worker_condition);
  cnet_mutex_destroy(&server->worker_mutex);
  free(server);
}

int CNET_CALL
cnet_init(void)
{
#ifdef _WIN32
  WSADATA winsock_data;
  int result = WSAStartup(MAKEWORD(2, 2), &winsock_data);
  if (result != 0) {
    cnet_set_error("WSAStartup failed (Winsock error %d)", result);
    return CNET_ERROR;
  }
#else
  /* OpenSSL may write to a closed socket; suppress process-wide SIGPIPE. */
  (void)signal(SIGPIPE, SIG_IGN);
#endif

  if (OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS |
                         OPENSSL_INIT_LOAD_CRYPTO_STRINGS, NULL) != 1) {
    cnet_set_ssl_error("OpenSSL initialization failed");
#ifdef _WIN32
    WSACleanup();
#endif
    return CNET_ERROR;
  }

  cnet_error_buffer[0] = '\0';
  return CNET_OK;
}

void CNET_CALL
cnet_cleanup(void)
{
#ifdef _WIN32
  WSACleanup();
#endif
}

const char *CNET_CALL
cnet_version(void)
{
  return CNET_VERSION;
}

const char *CNET_CALL
cnet_last_error(void)
{
  return cnet_error_buffer;
}

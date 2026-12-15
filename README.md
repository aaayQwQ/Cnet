# CNet

CNet is a small C17 HTTP/1.1 and HTTPS library with a stable C ABI. It is designed to be called from C, C++, Rust, Go, Python, Java, C#, JavaScript and other languages through their native FFI mechanisms.

The library provides an HTTP client, an embeddable HTTP server, binary-safe request and response bodies, custom request headers, chunked message decoding, TLS 1.2 or newer, and a bounded number of concurrent server workers. OpenSSL 3.x is the only third-party runtime dependency. Networking uses the platform socket API; CNet does not depend on WinHTTP, WinINet, Qt, a scripting runtime, or a GUI framework.

## Build

The public API is in `include/cnet.h`; the implementation is `src/main.c`.

Linux:

```sh
gcc -std=c17 -O2 -Wall -Wextra -Wpedantic -Wconversion -Wshadow \
  -Wstrict-prototypes -Werror -fPIC -fvisibility=hidden \
  -DCNET_BUILD_SHARED -Iinclude -shared src/main.c \
  -o libcnet.so $(pkg-config --cflags --libs openssl) -pthread
```

Windows x64 builds are produced by the GitHub Actions workflow. The DLL links OpenSSL 3.x statically; Winsock and Windows system libraries remain operating-system dependencies.

## Basic use

Call `cnet_init()` once before using the library and balance it with `cnet_cleanup()`. A successful client call returns an owned response; release it with `cnet_response_free()`.

```c
cnet_response *response = NULL;
cnet_header headers[] = {
    { "Authorization", "Bearer YOUR_TOKEN" },
    { "Accept", "application/json" }
};

if (cnet_init() == CNET_OK) {
    if (cnet_request_send_ex("GET", "https://example.com/api", headers,
            sizeof(headers) / sizeof(headers[0]), NULL, 0, 10000,
            &response) == CNET_OK) {
        size_t size;
        const void *body = cnet_response_body(response, &size);
        /* Read exactly size bytes from body. */
        (void)body;
        cnet_response_free(response);
    }
    cnet_cleanup();
}
```

The server callback can inspect method, target, headers and body, then set the response status, headers and body. `cnet_server_listen()` blocks; call `cnet_server_stop()` from another thread to stop accepting connections. Call `cnet_server_free()` only after the listen call has returned. The server dispatches each accepted connection to a worker thread, with a hard limit of 128 active workers; connections accepted above the limit are closed. The callback can run concurrently, so application-owned shared state must be synchronized.

## Scope and operational notes

CNet 1.0 implements HTTP/1.1 over TCP and TLS. It deliberately closes each connection after one request. It does not implement HTTP/2, HTTP/3, WebSocket, proxies, automatic redirects, connection pooling, compression, `Expect: 100-continue`, or client-side streaming uploads/downloads. Request and response bodies are limited to 32 MiB by default; server request size can be lowered with `cnet_server_create()`.

The socket timeout applies to connect and socket I/O. Name resolution uses the operating system resolver and is not bounded by that timeout. HTTPS certificate verification is enabled; OpenSSL's default trusted-certificate paths are used. On systems without a configured CA bundle, set `SSL_CERT_FILE` to a PEM CA bundle before making HTTPS requests.

`cnet_last_error()` returns a thread-local diagnostic string. It is valid until the next CNet call that changes the error on the same thread. The API uses ordinary C ABI types and opaque handles; callers must not free or modify opaque objects except through the documented functions.

## License

GNU Lesser General Public License v3.0 or later. See [LICENSE](LICENSE).

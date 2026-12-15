# CNet

CNet is a portable C17 HTTP/1.1 and HTTPS library. It exposes a stable C ABI so programs written in C, C++, Rust, Go, Python, Java, C#, JavaScript and other languages can call it through their native FFI mechanisms.

The implementation is kept in `src/main.c`; the public interface is `include/cnet.h`. CNet provides an HTTP client and embeddable HTTP server, binary-safe bodies, custom headers, chunked message decoding and TLS through OpenSSL 3.x. It uses native socket APIs and has no GUI or scripting-runtime dependency.

## Build

Linux builds use GCC or Clang with C17 and OpenSSL development files. Run `make` to build and `make test` to run the HTTP and HTTPS integration tests.

Windows x64 DLL builds are automated by [GitHub Actions](.github/workflows/build.yml). The workflow cross-compiles with MinGW-w64 and links OpenSSL statically.

## API

Include `include/cnet.h`, call `cnet_init()` before use, and release returned responses with `cnet_response_free()`. The API header documents client, server and lifecycle functions. `README` intentionally stays short; the header is the API reference.

CNet targets low overhead, but network latency cannot be zero. Version 1.0 supports HTTP/1.1 only; it does not provide HTTP/2, HTTP/3, WebSocket, proxying or connection pooling. HTTPS certificate verification is enabled by default.

## License

LGPL-3.0-or-later. See [LICENSE](LICENSE).

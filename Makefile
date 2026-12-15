CC ?= cc
PKG_CONFIG ?= pkg-config
BUILD_DIR ?= build
PREFIX ?= /usr/local

CFLAGS ?= -O2
STRICT_CFLAGS = -std=c17 -Wall -Wextra -Wpedantic -Wconversion -Wshadow \
                -Wstrict-prototypes -Werror
OPENSSL_CFLAGS := $(shell $(PKG_CONFIG) --cflags openssl)
OPENSSL_LIBS := $(shell $(PKG_CONFIG) --libs openssl)

.PHONY: all test clean install

all: $(BUILD_DIR)/libcnet.so

$(BUILD_DIR):
	mkdir -p $@

$(BUILD_DIR)/libcnet.so: src/main.c include/cnet.h | $(BUILD_DIR)
	$(CC) $(STRICT_CFLAGS) $(CFLAGS) -fPIC -fvisibility=hidden \
		-DCNET_BUILD_SHARED -Iinclude -shared src/main.c \
		-o $@ $(OPENSSL_CFLAGS) $(OPENSSL_LIBS) -pthread

$(BUILD_DIR)/cnet-smoke: tests/smoke.c src/main.c include/cnet.h | $(BUILD_DIR)
	$(CC) $(STRICT_CFLAGS) $(CFLAGS) -Iinclude tests/smoke.c src/main.c \
		-o $@ $(OPENSSL_CFLAGS) $(OPENSSL_LIBS) -pthread

$(BUILD_DIR)/cnet-tls-smoke: tests/tls.c src/main.c include/cnet.h | $(BUILD_DIR)
	$(CC) $(STRICT_CFLAGS) $(CFLAGS) -Iinclude tests/tls.c src/main.c \
		-o $@ $(OPENSSL_CFLAGS) $(OPENSSL_LIBS) -pthread

test: $(BUILD_DIR)/cnet-smoke $(BUILD_DIR)/cnet-tls-smoke
	timeout 20s $(BUILD_DIR)/cnet-smoke
	openssl req -x509 -newkey rsa:2048 -nodes \
		-keyout $(BUILD_DIR)/test-key.pem \
		-out $(BUILD_DIR)/test-cert.pem -days 1 \
		-subj "/CN=127.0.0.1" \
		-addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1
	timeout 20s $(BUILD_DIR)/cnet-tls-smoke \
		$(BUILD_DIR)/test-cert.pem $(BUILD_DIR)/test-key.pem

install: $(BUILD_DIR)/libcnet.so
	install -d $(DESTDIR)$(PREFIX)/include $(DESTDIR)$(PREFIX)/lib
	install -m 0644 include/cnet.h $(DESTDIR)$(PREFIX)/include/cnet.h
	install -m 0755 $(BUILD_DIR)/libcnet.so $(DESTDIR)$(PREFIX)/lib/libcnet.so

clean:
	rm -rf $(BUILD_DIR)

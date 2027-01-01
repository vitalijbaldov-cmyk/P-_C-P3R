# Makefile для pi-cipher (C99, GNU make: Linux, macOS, MSYS2/MinGW; для BSD make используйте CMake или build.sh).
#
# Примеры:
#   make                      # сборка pi-cipher[.exe]
#   make test                 # сборка и запуск build/test_vectors (не собирает pi-cipher)
#   Примечание: при переключении USE_LIBSECRET выполняйте make clean (флаги не входят в зависимости).
#   make USE_LIBSECRET=0      # Linux/*BSD: использовать secret-tool вместо libsecret
#   make CC=clang CFLAGS="-O3 -g"
#   make clean

CC ?= cc
CFLAGS ?= -O2
CFLAGS += -std=c99 -Wall -Wextra -Wpedantic
CPPFLAGS += -Iinclude

CORE_COMMON := src/pi_base64.c src/pi_cipher.c src/pi_crypto.c src/pi_keyring.c src/pi_platform.c

ifeq ($(OS),Windows_NT)
    EXEEXT := .exe
    KR_SRC := src/keyring_win.c
    LDLIBS += -ladvapi32 -lbcrypt
    ifneq ($(findstring clang,$(CC)),clang)
        LDFLAGS += -static
    endif
else
    EXEEXT :=
    UNAME_S := $(shell uname -s)
    ifeq ($(UNAME_S),Darwin)
        KR_SRC := src/keyring_macos.c
        LDLIBS += -framework Security -framework CoreFoundation
    else
        KR_SRC := src/keyring_unix.c
        USE_LIBSECRET ?= 1
        PKG_CONFIG ?= pkg-config
        ifeq ($(USE_LIBSECRET),1)
            HAVE_LIBSECRET := $(shell $(PKG_CONFIG) --exists libsecret-1 2>/dev/null && echo 1 || echo 0)
        else
            HAVE_LIBSECRET := 0
        endif
        ifeq ($(HAVE_LIBSECRET),1)
            CPPFLAGS += $(shell $(PKG_CONFIG) --cflags libsecret-1) -DPI_HAVE_LIBSECRET=1
            LDLIBS += $(shell $(PKG_CONFIG) --libs libsecret-1)
        endif
    endif
endif

CORE_SRCS := $(CORE_COMMON) $(KR_SRC)
BIN := pi-cipher$(EXEEXT)
TEST_BIN := build/test_vectors$(EXEEXT)

.PHONY: all test clean install

all: $(BIN)

$(BIN): src/main.c $(CORE_SRCS) $(wildcard include/*.h)
	$(CC) $(CPPFLAGS) $(CFLAGS) src/main.c $(CORE_SRCS) -o $@ $(LDFLAGS) $(LDLIBS)

$(TEST_BIN): tests/test_vectors.c $(CORE_SRCS) $(wildcard include/*.h)
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) tests/test_vectors.c $(CORE_SRCS) -o $@ $(LDFLAGS) $(LDLIBS)

test: $(TEST_BIN)
	./$(TEST_BIN)

clean:
	rm -rf build $(BIN) *.o *.obj

PREFIX ?= /usr/local
install: $(BIN)
	install -m 755 $(BIN) "$(DESTDIR)$(PREFIX)/bin/pi-cipher"

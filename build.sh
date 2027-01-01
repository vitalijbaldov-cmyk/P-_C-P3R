#!/bin/sh
# Сборка pi-cipher на Linux, macOS, *BSD (а также MSYS2 под Windows).
# Переменные окружения:
#   CC             — компилятор C (по умолчанию cc / gcc)
#   CFLAGS         — дополнительные флаги (по умолчанию -O2 -Wall -Wextra -Wpedantic)
#   USE_LIBSECRET  — 1 (по умолчанию) искать libsecret-1 через pkg-config, 0 — сразу secret-tool
#   SKIP_TESTS     — 1 — не запускать test_vectors после сборки

set -eu

cd "$(dirname "$0")"

CC="${CC:-cc}"
CFLAGS="${CFLAGS:--O2 -Wall -Wextra -Wpedantic}"
CPPFLAGS="${CPPFLAGS:-} -Iinclude"
LDFLAGS="${LDFLAGS:-}"
USE_LIBSECRET="${USE_LIBSECRET:-1}"
SKIP_TESTS="${SKIP_TESTS:-0}"

UNAME_S="$(uname -s)"
mkdir -p build

case "$UNAME_S" in
    MINGW*|MSYS*|CYGWIN*)
        OUT="pi-cipher.exe"
        TEST_OUT="build/test_vectors.exe"
        KR_SRC="src/keyring_win.c"
        EXTRA_LDLIBS="-ladvapi32 -lbcrypt"
        STATIC_FLAG="-static"
        ;;
    Darwin)
        OUT="pi-cipher"
        TEST_OUT="build/test_vectors"
        KR_SRC="src/keyring_macos.c"
        EXTRA_LDLIBS="-framework Security -framework CoreFoundation"
        STATIC_FLAG=""
        ;;
    *)
        OUT="pi-cipher"
        TEST_OUT="build/test_vectors"
        KR_SRC="src/keyring_unix.c"
        STATIC_FLAG=""
        EXTRA_LDLIBS=""
        if [ "$USE_LIBSECRET" = "1" ] && command -v pkg-config >/dev/null 2>&1 && pkg-config --exists libsecret-1; then
            CPPFLAGS="$CPPFLAGS -DPI_HAVE_LIBSECRET=1 $(pkg-config --cflags libsecret-1)"
            EXTRA_LDLIBS="$(pkg-config --libs libsecret-1)"
            echo "[СБОРКА] Keyring: libsecret-1 (Secret Service)"
        else
            echo "[СБОРКА] Keyring: утилита secret-tool (пакет libsecret-tools)"
        fi
        ;;
esac

CORE_SRC="src/pi_base64.c src/pi_cipher.c src/pi_crypto.c src/pi_keyring.c src/pi_platform.c $KR_SRC"

echo "[СБОРКА] $CC ($UNAME_S) -> $OUT"
# shellcheck disable=SC2086
"$CC" $CPPFLAGS $CFLAGS $STATIC_FLAG src/main.c $CORE_SRC -o "$OUT" $LDFLAGS $EXTRA_LDLIBS

echo "[СБОРКА] Тесты -> $TEST_OUT"
# shellcheck disable=SC2086
"$CC" $CPPFLAGS $CFLAGS $STATIC_FLAG tests/test_vectors.c $CORE_SRC -o "$TEST_OUT" $LDFLAGS $EXTRA_LDLIBS

if [ "$SKIP_TESTS" != "1" ]; then
    echo "[ТЕСТЫ] Запуск $TEST_OUT ..."
    "./$TEST_OUT"
fi

echo "[ГОТОВО] Собрано: $(pwd)/$OUT"

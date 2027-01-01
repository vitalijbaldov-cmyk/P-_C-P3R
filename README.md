# π-Cipher на C99 (`pi-cipher`)

Кроссплатформенная реализация `pi_cipher.py` (v4.1) на чистом C99 (Windows, Linux, macOS; переносимый код для *BSD) с **побитовой совместимостью форматов данных, файлов ключей `.key` и хранилища keyring** с Python-эталоном.

- **Криптография внутри проекта (без внешних криптобиблиотек)**: SHA-256, HMAC-SHA256, HKDF-SHA256, ChaCha20, Poly1305 (5 лимбов по 26 бит на `uint64_t`), AEAD ChaCha20-Poly1305 (RFC 8439). Реализации проверены официальными тестовыми векторами NIST/RFC.
- **Системные вызовы ОС используются только для**:
  - CSPRNG: `BCryptGenRandom` (Windows), `arc4random_buf` (macOS, *BSD), `getrandom` через `syscall(SYS_getrandom)` с запасным вариантом `/dev/urandom` (Linux);
  - хранилища паролей (keyring): Windows Credential Manager (`advapi32`), macOS Keychain (`Security.framework`), Linux/*BSD Secret Service (`libsecret-1` или внешняя утилита `secret-tool`).

> **Важно**: файл `pi.b64` (ASCII-цифры в base64, SHA-256 `17d9aa290f3f5c5e58663a2d3607bbed9c44e55831b9aadcc1ca9abfdbc1a4c9`) должен лежать рядом с исполняемым файлом (или указываться явно — см. ниже). Шифрование/расшифровка производит тот же поток цифр π, что и `pi_cipher.py`: доменная константа `AAD` зависит от SHA-256 этих цифр.

---

## 1. Структура каталога

```
PI_C/
├── include/               # публичные и внутренние заголовки
│   ├── pi_base64.h
│   ├── pi_cipher.h
│   ├── pi_crypto.h
│   ├── pi_keyring.h
│   └── pi_platform.h
├── src/
│   ├── pi_base64.c        # строгий/пробельный base64
│   ├── pi_cipher.c        # KDF, raw AEAD, visual, PIFILE v1, проверка pi.b64
│   ├── pi_crypto.c        # SHA-256, HMAC, HKDF, ChaCha20, Poly1305, AEAD, CSPRNG
│   ├── pi_keyring.c       # шардинг мастер-ключа в keyring (2 чанка + манифест)
│   ├── pi_platform.c      # UTF-8 пути, консоль, stat/rename, exe dir, права
│   ├── keyring_win.c      # Windows Credential Manager (WinVault)
│   ├── keyring_macos.c    # macOS Keychain (Security.framework)
│   ├── keyring_unix.c     # Secret Service: libsecret-1 и/или secret-tool
│   └── main.c             # CLI и атомарная запись выходных файлов
├── tests/
│   ├── test_vectors.c     # юнит-тесты криптографии и форматов (273 проверки)
│   ├── cross_test.py      # сквозные тесты совместимости Python <-> C
│   └── Dockerfile.linux   # рецепт тестового Docker-образа для Linux
├── CMakeLists.txt
├── Makefile               # GNU make
├── build.bat              # Windows (MSVC cl / MinGW gcc / clang)
├── build.sh               # POSIX sh (Linux, macOS, *BSD, MSYS2)
└── pi.b64                 # константа домена (проверяется по SHA-256)
```

Статическая библиотека ядра `pi_core` (`pi_base64`, `pi_cipher`, `pi_crypto`, `pi_keyring`, `pi_platform` + платформенный бэкенд keyring) может использоваться и без CLI `src/main.c` через заголовки из `include/`.

---

## 2. Сборка

Код написан на C99. Компиляторы: GCC, Clang, MSVC (`cl`, режим `/std:c11`, т.к. MSVC не имеет отдельного переключателя C99). Флаги предупреждений: `-Wall -Wextra -Wpedantic` (проверяется также сборка с `-Werror` и без единого предупреждения), у MSVC `/W4`.

### Зависимости линковки по платформам

| Платформа | Бэкенд keyring | Библиотеки линковки / пакеты |
|---|---|---|
| Windows | WinVault (`CredReadW`/`CredWriteW`/`CredDeleteW`) | `bcrypt`, `advapi32` (`-lbcrypt -ladvapi32` для GCC; `bcrypt.lib advapi32.lib` для MSVC) |
| macOS | Keychain (`SecItem*`) | `-framework Security -framework CoreFoundation` |
| Linux / *BSD | Secret Service через `libsecret-1` (по умолчанию, если найден через `pkg-config`) | `pkg-config --cflags --libs libsecret-1` (пакет разработки `libsecret-1-dev` на Debian/Ubuntu) |
| Linux / *BSD | Secret Service через `secret-tool` (если libsecret отключён или не найден) | дополнительных библиотек не нужно; в рантайме нужна утилита `secret-tool` из пакета `libsecret-tools` (Debian/Ubuntu) / `libsecret` (Arch/Fedora) |

### 2.1 Windows: `build.bat`

Скрипт сам находит компилятор (порядок: `PI_CC` -> `gcc` в `PATH` -> MSYS2 `C:\msys64\ucrt64` / `mingw64` -> `clang` -> MSVC `cl`), собирает `pi-cipher.exe` и `build\test_vectors.exe`, линкует нужные библиотеки и запускает юнит-тесты.

```bat
build.bat
rem Дополнительные флаги передаются компилятору:
build.bat -O2 -Werror

rem Принудительно MSVC (в терминале с настроенным окружением MSVC / Developer Command Prompt):
set PI_CC=cl
build.bat
```

Для GCC/MinGW `build.bat` линкует `-static -ladvapi32 -lbcrypt`; для MSVC использует `cl /nologo /std:c11 /O2 /W4 /MT /utf-8 ... advapi32.lib bcrypt.lib`.

### 2.2 CMake (все ОС, рекомендуемый способ)

Опции CMake:

| Опция | По умолчанию | Назначение |
|---|---|---|
| `PI_USE_LIBSECRET` | `ON` | Linux/Unix: искать `libsecret-1` через `pkg-config`; `OFF` или отсутствие пакета — режим `secret-tool` |
| `PI_BUILD_TESTS` | `ON` | собирать и регистрировать в CTest `test_vectors` |
| `PI_ENABLE_SANITIZERS` | `OFF` | GCC/Clang: добавить `-fsanitize=address,undefined -fno-omit-frame-pointer -g` |

Примеры (в Linux/*BSD/macOS `cmake --build` использует Make или Ninja по `-G`):

```sh
# Linux с libsecret
cmake -S . -B build -DPI_USE_LIBSECRET=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure

# Linux/*BSD без libsecret (только secret-tool)
cmake -S . -B build-st -DPI_USE_LIBSECRET=OFF -DCMAKE_BUILD_TYPE=Release
cmake --build build-st -j
ctest --test-dir build-st --output-on-failure

# Сборка с ASan + UBSan (Linux)
cmake -S . -B build-asan -DPI_ENABLE_SANITIZERS=ON -DCMAKE_BUILD_TYPE=Debug
cmake --build build-asan -j
ctest --test-dir build-asan --output-on-failure
```

На Windows из Developer PowerShell / x64 Native Tools Command Prompt:

```bat
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

При сборке `pi-cipher` CMake автоматически копирует `pi.b64` рядом с исполняемым файлом (если он есть в исходном каталоге). Установка: `cmake --install build --prefix /usr/local` (или `cmake --install build --config Release`).

### 2.3 GNU Makefile

`Makefile` использует синтаксис **GNU make** (`ifeq`, `$(wildcard)`, `$(shell)`) — подходит для Linux, macOS, MSYS2/MinGW. Для BSD make используйте CMake или `build.sh`.

```sh
make                        # собрать ./pi-cipher[.exe]
make test                   # собрать и запустить build/test_vectors (НЕ собирает pi-cipher)
make all test USE_LIBSECRET=1
make all test USE_LIBSECRET=0
make CC=clang CFLAGS="-O3 -g"
make clean
make install PREFIX=/usr/local DESTDIR=/tmp/stage
```

На Windows (`OS=Windows_NT`) автоматически выбирается `src/keyring_win.c` и `-ladvapi32 -lbcrypt` (для GCC также `-static`).

> **Важно**: переключение `USE_LIBSECRET` меняет только флаги компиляции, а не список зависимостей цели, поэтому перед повторной сборкой с другим `USE_LIBSECRET` выполняйте `make clean`.

### 2.4 `build.sh` (POSIX sh: Linux, macOS, *BSD, MSYS2)

Скрипт на чистом `/bin/sh` собирает `./pi-cipher` и `./build/test_vectors` и запускает юнит-тесты (при `SKIP_TESTS=1` только собирает).

Управляющие переменные окружения:

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `CC` | `cc` | компилятор C |
| `CFLAGS` | `-O2 -Wall -Wextra -Wpedantic` | флаги компилятора (заменяют значение по умолчанию целиком, поэтому для дополнения указывайте полный список) |
| `CPPFLAGS` | *(пусто)* | препроцессорные флаги (`-Iinclude` и флаги libsecret добавляются автоматически) |
| `LDFLAGS` | *(пусто)* | флаги линковщика |
| `USE_LIBSECRET` | `1` | `1` — искать `libsecret-1` через `pkg-config`, `0` — собрать сразу под `secret-tool` |
| `SKIP_TESTS` | `0` | `1` — не запускать `test_vectors` после сборки |

```sh
./build.sh
USE_LIBSECRET=0 ./build.sh
CC=clang CFLAGS="-O2 -Wall -Wextra -Wpedantic -Werror" ./build.sh
```

При ручной сборке одной командой на Linux без libsecret:

```sh
cc -std=c99 -O2 -Wall -Wextra -Wpedantic -Iinclude \
   src/main.c src/pi_base64.c src/pi_cipher.c src/pi_crypto.c \
   src/pi_keyring.c src/pi_platform.c src/keyring_unix.c -o pi-cipher
```

С `libsecret`:

```sh
cc -std=c99 -O2 -Wall -Wextra -Wpedantic -DPI_HAVE_LIBSECRET=1 -Iinclude \
   $(pkg-config --cflags libsecret-1) \
   src/main.c src/pi_base64.c src/pi_cipher.c src/pi_crypto.c \
   src/pi_keyring.c src/pi_platform.c src/keyring_unix.c \
   -o pi-cipher $(pkg-config --libs libsecret-1)
```

На *BSD `keyring_unix.c` использует `fork`/`execvp`/`poll`/`getrandom` или `arc4random_buf` — все они есть в базовой системе без дополнительных библиотек; при сборке с `libsecret` используйте флаги `pkg-config --cflags --libs libsecret-1`.

---

## 3. Форматы данных (совместимость с `pi_cipher.py`)

### 3.1 Мастер-ключ и файл `.key`

- Мастер-ключ — ровно **1024 байта** (8192 бита) случайных данных из CSPRNG.
- Файл `.key` — обычный текстовый файл: **стандартный base64 от 1024 байт (1368 символов) + один символ `\n`** (итого 1369 байт). При чтении C допускает окружающие ASCII-пробельные символы (` `, `\t`, `\r`, `\n`, `\v`, `\f`), но сама строка base64 декодируется строго (валидный алфавит, корректный padding, ровно 1024 байта после декодирования).
- Файлы ключей, созданные C (`keygen -o`, `export-key`) и Python (`keygen -o`), взаимозаменяемы.

### 3.2 Доменная константа `pi.b64` и `AAD`

- Проверяется SHA-256 файла `pi.b64` (до декодирования base64, сырые байты файла) — должен быть равен `17d9aa290f3f5c5e58663a2d3607bbed9c44e55831b9aadcc1ca9abfdbc1a4c9`.
- Файл с префиксом `PISEAL` распознаётся как старая запечатанная версия (`verify-pi` выводит сообщение и возвращает `1`, шифрование не выполняется).
- Из `pi.b64` удаляются только `\r`, `\n`, пробел и `\t`, затем строгий base64-декодер получает строку из цифр `0-9`.
- `AAD` (ровно **45 байт**):
  `"pi-cipher-v3"` (12 байт) `||` `0x03` (версия `PI_VERSION = 3`) `||` `SHA256(ascii_цифры_pi)` (32 байта).

### 3.3 Порядок поиска `pi.b64` и ленивая проверка

C ищет `pi.b64` в следующем порядке:

1. `--pi-file PATH` (если опция задана и непуста — путь используется как есть, без проверки существования заранее);
2. переменная окружения `PI_B64_PATH` (если непуста — используется как есть);
3. `<папка исполняемого файла pi-cipher>/pi.b64` (если такой файл существует);
4. `./pi.b64` (в текущем рабочем каталоге).

Проверка `pi.b64` и построение `AAD` выполняются **лениво** — только в командах `enc`, `dec`, `encf`, `decf` и `verify-pi` (и только если команде вообще требуется шифрование: например, при ошибке «файл существует» проверка `pi.b64` не требуется). Команды `keygen`, `import-key`, `export-key`, `delete-key`, `keyring-info`, `fileinfo`, `--help` работают без `pi.b64` вообще. (У Python-скрипта `pi.b64` грузится при импорте модуля — см. раздел «Отличия от Python»).

### 3.4 KDF и raw-формат (`enc`, `dec` и визуальные файлы)

- Из мастер-ключа (1024 байта) и случайной соли `salt` (16 байт) выводится 32-байтовый ключ:
  **HKDF-SHA256**(IKM = master, salt = salt (16 байт), info = `"pi-cipher-v3-enc"` (16 байт), L = 32).
- Шифрование — **ChaCha20-Poly1305 AEAD** (RFC 8439): nonce 12 байт, тег 16 байт, `AAD` (45 байт) как дополнительные аутентифицируемые данные.
- Структура raw-блоба (бинарный формат внутри visual):
  ```
  0x03 || salt(16) || nonce(12) || ciphertext || tag(16)
  ```
  Минимальная длина — **45 байт** (`1 + 16 + 12 + 16`, при пустом открытом тексте). Для непустого открытого текста `длина = 45 + len(pt)` (тег 16 байт входит в `ct || tag`).
- Сравнение тега Poly1305 в реализации выполняется за постоянное время (без раннего выхода, накопление XOR в `volatile`), при любой ошибке аутентификации расшифрованный буфер зануляется и освобождается.

### 3.5 Visual-кодировка

Алфавит: `ALPH = "0123456789ABCDEFGHIJ"` (20 символов, только верхний регистр `A-J` и цифры `0-9`).

- Каждый байт `b` (0..255) кодируется **двумя символами по основанию 20**: `ALPH[b / 20]`, `ALPH[b % 20]` (первый символ пары всегда в диапазоне `0`..`C`).
- Между группами по 5 символов ставится дефис `-`: `-` вставляется перед символом с индексом `i`, где `i > 0` и `i % 5 == 0` (после последней группы дефиса нет).
- При декодировании C пропускает дефисы `-` и **только ASCII-пробельные символы** (` `, `\t`, `\n`, `\r`, `\v`, `\f`). Остальные символы должны принадлежать `ALPH`; после удаления разделителей длина должна быть чётной, а значение каждой пары `a * 20 + b` — не больше 255 (иначе ошибка формата, код возврата `1`).

### 3.6 Бинарный файловый формат `PIFILE` v1 (`encf` без `--visual`)

Потоковый формат для больших файлов, идентичный Python `_encrypt_file_binary`:

1. **Заголовок (31 байт)**: `"PIFILE"` (6 байт) `||` `0x01` (версия) `||` `salt(16)` `||` `base_nonce(8)`.
2. Ключ потока — `HKDF-SHA256(master, salt, "pi-cipher-v3-enc", 32)`, единый на файл.
3. **Блоки данных**: открытый файл режется на куски по `CHUNK_SIZE = 65536` (64 КиБ). Для блока с индексом `counter` (начинается с `0`, шаг 1):
   - nonce (12 байт): `base_nonce(8) || be32(counter)`;
   - AAD: `AAD || "|chunk|" || be64(counter)` (`45 + 7 + 8 = 60` байт);
   - в файл записывается `be32(ct_len) || (ciphertext || tag)`; `ct_len` лежит в пределах `16 .. MAX_CHUNK_CT` (`65552`).
4. **Терминатор конца файла** (обязателен): пустой шифротекст (`pt = b""`) для `counter = N` (где `N` — число блоков данных; для пустого файла `N = 0`), nonce `base_nonce || be32(N)`, AAD `AAD || "|end|" || be64(N)`:
   - записывается `be32(16) || tag(16)` (20 байт).

Расшифровка проверяет:
- magic `PIFILE` и версию `0x01`;
- длину каждого чтения (`4` байта длины и `ct_len` байт данных, иначе «файл обрезан»);
- `16 <= ct_len <= 65552`;
- сначала пытается аутентификация с `AAD` чанка (`|chunk|`); если она не прошла — пробует AAD терминатора (`|end|`) и дополнительно требует, чтобы расшифрованный текст был пустым, а **после терминатора не было ни одного байта**;
- при ошибке AEAD выходной файл не подменяется (запись идёт во временный файл, который удаляется).

### 3.7 Визуальный файловый формат (`encf --visual`, расширение `.pitxt`)

Это **НЕ** `PIFILE`: весь файл целиком шифруется одним вызовом raw-шифрования (`_encrypt_raw` / `pi_encrypt_raw`), результат кодируется в visual-строку и дописывается `\n` (итоговый файл ASCII).

`decf` определяет тип файла **по содержимому**, а не по расширению: если первые 6 байт равны `"PIFILE"`, используется бинарный потоковый разбор, иначе файл читается как visual-текст.

---

## 4. Хранилище ключей (keyring)

C использует тот же формат шардинга, что и Python `pi_cipher.py` (`keyring_store`/`keyring_load`), поэтому ключи можно читать/записывать обеими реализациями без конвертации:

- Мастер-ключ (1024 байта) делится на **2 чанка по 512 байт**.
- Каждый чанк сохраняется как base64-строка из **684 символов** под именем `<user_base>_0` и `<user_base>_1` внутри namespace `<service>`.
- Манифест под именем `<user_base>_count` хранит строку `"2"`.
- Значения по умолчанию (как константы `KEYRING_SERVICE` / `KEYRING_USER` в Python):
  - `service` = `"pi-cipher-python"`
  - `user_base` = `"master-1024b"`
- Имена `service` и `user_base` можно переопределить опциями `--service` и `--user-base` (это расширение C; Python-скрипт использует только жёстко заданные константы модуля).

Поведение операций с ключом в keyring совпадает с Python:
- `keygen` без `-o` пишет новый ключ в keyring и отказывается перезаписывать существующий без `--force` («Ключ уже есть в keyring. Используйте --force для перезаписи.»). С `keygen -o FILE` ключ пишется в файл (флаг `--force` там на запись файла не влияет — перезапись существующего файла через `-o` разрешена, как в Python `write_text` — см. раздел про атомарную запись). *Уточнение*: для `keygen -o` Python и C перезаписывают файл без дополнительного `-f`; проверка `--force` относится к записи в keyring.
- `import-key INPUT` читает `.key` (base64, 1024 байта) и кладёт в keyring; без `--force` (`-f`) не перезаписывает существующий ключ.
- `export-key OUT` выгружает мастер-ключ из keyring в `.key` (`0600` на POSIX).
- `delete-key` удаляет чанки и манифест; выводит `Удалено чанков: 2/2 (+ манифест)` (на пустом ключе завершается с кодом `1` и сообщением `Ключа нет в keyring.`).
- `keyring-info` показывает манифест, размеры чанков и суммарный размер (вывод совпадает с Python), возвращает `0` при целом ключе и `1` при отсутствии/повреждении.
- При чтении ключа из keyring проверяется манифест (`int`), наличие всех чанков, строгий base64 каждого чанка и итоговая длина ровно 1024 байта; временные буферы зануляются.

### 4.1 Windows: Credential Manager (`keyring_win.c`)

Используются Win32 `CredReadW`, `CredWriteW`, `CredDeleteW` — те же вызовы, что и в `keyring.backends.Windows.WinVaultKeyring` пакета Python `keyring`. Учтено поведение WinVault при коллизиях имён между разными `username` (комбинированные имена `user@service`), поэтому несколько `user_base` в одном `service` не затирают друг друга. Проверено сквозными тестами против Python `keyring` на Windows.

### 4.2 macOS: Keychain (`keyring_macos.c`)

Реализован класс `kSecClassGenericPassword` с атрибутами `kSecAttrService` и `kSecAttrAccount` через Security.framework — соответствует `keyring.backends.macOS` (`api.set_generic_password`):

- чтение: `SecItemCopyMatching` с `kSecMatchLimitOne` и `kSecReturnData = kCFBooleanTrue` (принимаются `CFData` и `CFString`); `errSecItemNotFound` (`-25300`) трактуется как «нет записи»;
- запись: `SecItemDelete` (допускает `-25300`), затем `SecItemAdd` с `kSecValueData` (`CFData` из UTF-8 байт) — ровно как Python `keyring` для macOS (чтобы Python читал значение без проблем с label/update);
- удаление: `SecItemDelete` (`-25300` -> «не найдено»);
- ошибки `-128` (user canceled), `-25308` (interaction not allowed / locked), `-25293` (auth failed) сопровождаются подсказкой выполнить `security unlock-keychain`.

> **Статус проверки macOS**: код собран синтаксически и скомпилирован в объектные файлы с `-std=c99 -Wall -Wextra -Wpedantic -Werror -D__APPLE__` с заглушками объявлений Apple SDK, но **не запускался на реальном macOS и не линковался с настоящим Security.framework**. Перед боевым использованием на Mac обязательно соберите и прогоните тесты на самом Mac.

### 4.3 Linux / *BSD: Secret Service (`keyring_unix.c`)

Поддерживаются два режима (оба полностью совместимы между собой и с Python `keyring.backends.SecretService.Keyring`):

1. **`libsecret-1` (по умолчанию при наличии dev-пакета)** — прямые синхронные вызовы в процессе:
   - чтение: `secret_password_lookupv_sync` с хеш-таблицей атрибутов `{service, username}` и схемой `NULL` (по умолчанию `org.freedesktop.Secret.Generic` — та же схема, которую использует Python `keyring`); поиск без привязки к label находит и записи `secret-tool`, и записи Python;
   - запись: `secret_password_storev_sync` с атрибутами `{service, username, application="Python keyring library"}`, `collection = NULL` (default collection) и label `"Password for '<username>' on '<service>'"` (формат label Python `keyring`);
   - удаление: `secret_password_clearv_sync` по `{service, username}`.
2. **`secret-tool`** — внешний процесс, запускаемый через `fork` + `execvp` **без shell** (аргументы передаются напрямую массивом `argv`, исключена инъекция команд через имя сервиса/пользователя):
   - `secret-tool lookup service S username U` (код `0` — найдено; код `1` с пустым `stderr` — не найдено; код `127` — утилита не установлена);
   - `secret-tool store --label=... service S username U application "Python keyring library"` (значение передаётся через `stdin` пайп, не попадает в командную строку/`ps`!);
   - `secret-tool clear service S username U`;
   - чтение `stdout`/`stderr` ребёнка ведётся через `poll()` с ограничением буферов (защита от исчерпания памяти и блокировок по пайпам), `SIGPIPE` корректно игнорируется при записи в закрывшийся stdin.

Как выбрать режим:

- на этапе сборки: `USE_LIBSECRET=0` (Makefile/`build.sh`) или `-DPI_USE_LIBSECRET=OFF` (CMake) — бинарник вообще не линкуется с `libsecret` и использует `secret-tool`;
- в рантайме для сборки с `libsecret`: переменная окружения **`PI_CIPHER_KEYRING=secret-tool`** принудительно переключает бинарник на вызов `secret-tool`.

Требования к окружению: должен быть запущен D-Bus сессии и Secret Service (`gnome-keyring-daemon`, KWallet через Secret Service мост и т.п.), а коллекция ключей разблокирована (`GNOME_KEYRING_CONTROL` / `DBUS_SESSION_BUS_ADDRESS` в окружении процесса). В headless-среде без разблокированного keyring вы получите понятную ошибку с советом использовать `--key-file`, `--key` или `PI_CIPHER_KEY` (программа не зависает и не падает с traceback).

---

## 5. Интерфейс командной строки (CLI)

```
pi-cipher [общие_опции] <команда> [опции команды] [общие_опции]
```

Опции можно ставить **как до, так и после имени подкоманды**. Поддерживаются формы `--opt значение`, `--opt=значение`, `-o значение`, `-oзначение`, а также разделитель `--` (всё после него — позиционные аргументы, даже если начинаются с `-`). `-h`, `--help` или аргумент `help` печатают справку и возвращают `0`.

### Команды

| Команда | Параметры и опции | Описание |
|---|---|---|
| `keygen` | `[-o FILE] [--force]` | Сгенерировать 1024-байтовый мастер-ключ: в keyring (по умолчанию) или в файл `FILE` (`-o`) |
| `import-key` | `INPUT [--force]` | Импортировать `.key` (base64) из `INPUT` в keyring |
| `export-key` | `OUT` | Экспортировать мастер-ключ из keyring в файл `OUT` |
| `delete-key` | — | Удалить мастер-ключ из keyring |
| `keyring-info` | — | Информация о манифесте и чанках мастер-ключа в keyring |
| `verify-pi` | — | Проверить наличие, размер и SHA-256 файла `pi.b64` (без ключа) |
| `enc` | `DATA [-o FILE] [--key-file F \| --key B64]` | Зашифровать данные (`DATA` или сырые байты из `stdin`, если `DATA` равен `-`) в visual-строку. Без `-o` — в stdout с `\n`; с `-o` — в файл (`...\n`) |
| `dec` | `DATA [-o FILE] [--key-file F \| --key B64]` | Расшифровать visual (`DATA` или текст из `stdin` при `-`). С `-o` — записать сырые байты в `FILE`. Без `-o`: если результат валидный UTF-8 — вывести текст + `\n`; если не UTF-8 — вывести сырые байты как есть (без `\n`) |
| `encf` | `INPUT [-o FILE] [-f] [--visual] [--key-file F \| --key B64]` | Зашифровать файл: бинарный `PIFILE` (`.pi` по умолчанию) или visual (`--visual`, `.pitxt` по умолчанию). Без `-f` не перезаписывает существующий выход |
| `decf` | `INPUT [-o FILE] [-f] [--key-file F \| --key B64]` | Расшифровать файл, определив формат по magic `PIFILE` (иначе visual). Без `-o` имя выхода: срезается суффикс `.pitxt` или `.pi`, иначе дописывается `.dec`. Без `-f` не перезаписывает существующий файл |
| `fileinfo` | `INPUT` | Информация о файле (размер, наличие `PIFILE` magic, версия, salt, base_nonce, оценка числа чанков — как у Python; не требует ключа) |

Для `enc` с текстом, переданным прямо аргументом (`DATA` не `-`), в stderr печатается предупреждение: `ВНИМАНИЕ: текст передан аргументом — виден в ps/истории. Используйте '-' и stdin.` — идентично Python.

### Ключи и приоритет источника ключа (для `enc`, `dec`, `encf`, `decf`)

1. **`--key-file FILE`** — файл `.key` (непустой путь; читается строго, декодируется 1024 байта). Если указан `--key-file`, но файл битый/не найден — сразу ошибка `exit 1`, fallback на другие источники НЕ выполняется.
2. **`--key BASE64`** — непустой ключ base64 прямо в аргументе; строгий base64 (без пробельных), проверка длины ровно 1024 байта. В stderr печатается предупреждение о видимости ключа в `ps`/истории оболочки. Неверный base64 или длина — ошибка `exit 1` (без fallback).
3. **`PI_CIPHER_KEY`** (переменная окружения, **только в C-версии**) — если переменная задана и непуста: base64, при декодировании игнорируются ASCII-пробельные символы; должно получиться ровно 1024 байта. Ошибка — `exit 1` (без fallback).
4. **keyring** — если ни один из пунктов 1–3 не задан; используется `service`/`user_base` из `--service`/`--user-base` (или дефолты `pi-cipher-python` / `master-1024b`).

### Общие расширенные опции C

| Опция | Назначение |
|---|---|
| `--service NAME` | имя сервиса/namespace keyring (по умолчанию `pi-cipher-python`). Принимается всеми командами |
| `--user-base NAME` | базовое имя чанков в keyring (по умолчанию `master-1024b`). Принимается всеми командами |
| `--pi-file PATH` | явный путь к `pi.b64` (приоритет над `PI_B64_PATH` и автопоиском). Принимается всеми командами |

### Допустимость опций по подкомандам (строгость как у Python argparse)

Опции, которые Python argparse не предусматривает для данной подкоманды, отклоняются с кодом возврата **`2`** и сообщением `Ошибка аргументов: Недопустимая опция для команды '...'`:

- `--key-file` и `--key` разрешены **только** для `enc`, `dec`, `encf`, `decf` (для `keygen`, `import-key`, `export-key`, `delete-key`, `keyring-info`, `verify-pi`, `fileinfo` они отклоняются с кодом `2`, как и в Python).
- `--visual` — только `encf`.
- `--force` / `-f` — `keygen`, `import-key`, `encf`, `decf` (`-f` для `keygen`/`import-key` — расширение C, у Python там только `--force`).
- `-o` / `--out` / `--output` — `keygen` (`--output` — расширение C, у Python у `keygen` есть `-o`/`--out`), `enc`, `dec` (`--output` — расширение C), `encf`, `decf` (`--out` — расширение C, у Python у `encf`/`decf` есть `-o`/`--output`).
- `export-key`, `delete-key`, `keyring-info`, `verify-pi`, `fileinfo` принимают только свои позиционные аргументы (`export-key OUT`, `fileinfo INPUT`) и общие `--service`/`--user-base`/`--pi-file`.

### Переменные окружения

| Переменная | Описание |
|---|---|
| `PI_CIPHER_KEY` | Мастер-ключ в base64 (расширение C; игнорирует ASCII-пробельные, приоритет ниже `--key`, выше keyring) |
| `PI_B64_PATH` | Путь к `pi.b64` (расширение C; ниже `--pi-file`, выше автопоиска) |
| `PI_CIPHER_KEYRING` | Если равно `secret-tool`, сборка с `libsecret` использует `secret-tool` вместо `libsecret` (Linux/*BSD) |

### Коды возврата

- **`0`** — успешное выполнение (включая `--help` и запуск без аргументов, который выводит справку).
- **`1`** — ошибка выполнения: файл не найден / существует без `-f`, неверный формат base64 или visual, неверный мастер-ключ (ошибка аутентификации тега), повреждён `pi.b64` или неверный SHA-256, ключ не найден/повреждён в keyring, ошибка keyring-бэкенда, некорректный терминатор/обрезка `PIFILE`.
- **`2`** — ошибка разбора командной строки: неизвестная команда или опция, опция не допускается для данной команды, пропущено значение опции, неверное число позиционных аргументов.

---

## 6. Безопасность и надёжность

- **Атомарная запись всех выходных файлов**: `keygen -o`, `export-key`, `enc -o`, `dec -o`, `encf`, `decf` сначала пишут во временный файл `<целевой>.tmp-<16 hex-символов>` в **той же директории**, что и цель (гарантирует атомарность rename в пределах одной файловой системы). Для файлов ключей права **`0600`** выставляются `chmod` сразу после открытия временного файла, **до** записи в него байтов ключа.
- Завершение записи: `fflush` + `fsync` (`_commit` на Windows), затем `fclose` выходного `fout` **и** входного `fin` (обязательно до переименования — иначе на Windows замена открытого файла невозможна), и только затем атомарная замена цели (`rename` на POSIX, замещающее перемещение на Windows). При любой ошибке временный файл удаляется, а **ранее существовавший выходной файл не портится** (в том числе при запуске с `-f`, когда входной файл повреждён или ключ неверен).
- **Зануление чувствительных данных в памяти**: мастер-ключи, производные ключи ChaCha, декодированные ключи base64 и промежуточные буферы открытого текста затираются `pi_secure_zero` (`SecureZeroMemory` на Windows, `explicit_bzero` на платформах, где он есть, иначе запись через `volatile` указатель, защищающая от оптимизации компилятора). Буфер `pi_domain` содержит только публичный хеш цифр π.
- **CSPRNG**: ключи, соли и nonce никогда не генерируются `rand()` — только системный криптографический генератор.
- **Константное время проверки тега** и очистка промежуточного plaintext при ошибке аутентификации.
- **Не используйте `--key` и `enc "текст"` для реальных секретов**: аргументы командной строки видны другим пользователям через список процессов и остаются в истории shell. Предпочитайте `--key-file` (права `0600`), stdin (`enc -`) и keyring. `PI_CIPHER_KEY` тоже наследуется дочерними процессами — учитывайте это при настройке окружения.

---

## 7. Известные и намеренные отличия C-версии от `pi_cipher.py`

Форматы, `.key`, keyring, математика шифрования и семантика ошибок (`0`/`1`) совместимы; отличия касаются только UX, переносимости и надёжности записи:

1. **Ошибки без Python-traceback**: C печатает короткие понятные сообщения на русском в `stderr` и завершается кодом `1` (Python при некоторых исключениях — например `InvalidTag` внутри `cmd_decf` — перехватывает их и печатает `Ошибка: ...`, а внешние `sys.exit` также дают текст; в нештатных местах Python может вывести traceback — C никогда не печатает traceback).
2. **Атомарная запись выходных файлов и права `0600`**: Python открывает выходной файл напрямую (`open(out_path, "wb")` / `write_text`), поэтому при ошибке посередине может испортить уже существовавший файл. C пишет через временный файл + `fsync` + атомарный rename и ставит `0600` файлам ключей на POSIX. Python `keygen -o` на Linux оставляет права по umask (обычно `0644`) — **файл ключа от C безопаснее**; Python спокойно читает `0600`-файлы C.
3. **Ленивая проверка `pi.b64` и другой порядок поиска**: в Python `PI = _load_pi()` выполняется **при импорте модуля** — поэтому даже `pi_cipher.py --help` или `keyring-info` упадут, если рядом со скриптом нет валидного `pi.b64`, а путь жёстко равен `<папка pi_cipher.py>/pi.b64`. В C проверка `pi.b64` требуется только для `enc`/`dec`/`encf`/`decf`/`verify-pi`, путь настраивается (`--pi-file`, `PI_B64_PATH`, `<папка exe>/pi.b64`, `./pi.b64`).
4. **Переводы строк и кодировка вывода**: C всегда выводит UTF-8 и `\n` (на Windows перевод stdin/stdout/stderr в бинарный режим `_O_BINARY` отключает авто-подстановку `\r\n`). Python `print()` на Windows выводит `\r\n` (и может зависеть от кодировки консоли). На байты расшифрованного файла (`-o`) это не влияет — они побитово равны; различие только в служебных строках вроде `OK [visual]: ...` и выводе `dec` без `-o` на Windows.
5. **Дополнительные переменные окружения**: `PI_CIPHER_KEY`, `PI_B64_PATH`, `PI_CIPHER_KEYRING` (Python их не читает).
6. **Расширения разбора CLI**:
   - опции `--service`, `--user-base`, `--pi-file` (у Python их нет);
   - допускается запись `--opt=значение`, `-oFILE`, а также опций **до** подкоманды (например `pi-cipher --pi-file /path/pi.b64 --key-file k.key enc abc`);
   - синонимы `--output` и `--out` взаимозаменяемы везде, где разрешён `-o`; `-f` работает также для `keygen`/`import-key`;
   - `help` (первым аргументом), `-h`/`--help` в любой позиции и **запуск вообще без аргументов** печатают справку и возвращают **`0`**, тогда как Python argparse при отсутствии обязательной подкоманды или команде `help` выводит usage-ошибку и возвращает **`2`**.
7. **`decode_visual` и юникодные пробелы**: Python `decode_visual` делает `"".join(s.split())`, что удаляет **любые юникодные пробельные символы** (например неразрывный пробел U+00A0), а также читает вход через текстовый `sys.stdin.read()` (universal newlines превращает `\r\n` во входном потоке в `\n`, что на visual не влияет). C `pi_visual_decode` пропускает только **ASCII-пробельные** и `-` — посторонние не-ASCII символы считаются ошибкой формата (`exit 1`).
8. **Крайний случай имени файла ровно `.pi` или `.pitxt` в `decf` без `-o`**: в Python `Path(".pi").with_name("")` выбрасывает исключение `ValueError` (`Повреждён...` / traceback). C осознанно не создаёт пустое имя, а записывает результат в `.pi.dec` / `.pitxt.dec`.

---

## 8. Тестирование

### 8.1 Юнит-тесты C (`tests/test_vectors.c`)

273 проверки, не требуют ни сети, ни keyring, ни файла `pi.b64` (для тестов `pi_domain` AAD задаётся напрямую):
- константное сравнение, UTF-8 валидатор, безопасное зануление;
- SHA-256 (векторы FIPS/NIST, пустой ввод, многоблочные данные), HMAC-SHA256 (RFC 4231), HKDF-SHA256 (RFC 5869);
- ChaCha20 (RFC 8439, разные счётчики и длины, включая частичные блоки), Poly1305 (RFC 8439 и крайние случаи переполнения), AEAD ChaCha20-Poly1305 (RFC 8439 + проверка отклонения неверного тега/AAD);
- base64 (стандартный, строгий режим против режима с пробелами, длины `0..n` mod 3, ошибки padding);
- visual (раскладка 20-ичных пар, дефисы каждые 5 символов, пропуск ASCII-пробельных, отклонение букв вне `A-J`, нечётной длины и байт `>255`);
- round-trip `pi_encrypt_raw`/`pi_decrypt_raw` (пустой/непустой/крупный буфер, неверный ключ, повреждённый тег) и `PIFILE` v1 (пустой файл, границы `CHUNK_SIZE = 65536` (`65535`, `65536`, `65537`, несколько чанков), обрезка, битый терминатор, хвост после терминатора, неверный ключ).

Запуск:
- `build\test_vectors.exe` (Windows после `build.bat`);
- `./build/test_vectors` (после `make test` или `build.sh`);
- `ctest --test-dir build --output-on-failure` (после сборки CMake).

### 8.2 Сквозные тесты совместимости Python ↔ C (`tests/cross_test.py`)

Требуется Python 3 с пакетами `cryptography` и `keyring` (для полного keyring-теста).

```sh
python tests/cross_test.py \
    --py-script /path/to/pi_cipher.py \
    --pi-b64 /path/to/pi.b64 \
    --c-bin /path/to/pi-cipher
```

Полезные флаги:
- `--skip-keyring` — пропустить тесты keyring (если `keyring` не установлен, они пропускаются автоматически);
- если модуль `keyring` установлен, тесты keyring выполняются для системного бэкенда текущей ОС.

**Безопасность тестов keyring**: `cross_test.py` никогда не использует реальный сервис `pi-cipher-python`. Все операции ведутся только в сервисе `pi-cipher-c-test-<pid>` с уникальными `user_base` (`ub-<hex>`, `ub2-<hex>`, `ubst-<hex>`), а в блоке `finally` все созданные ключи удаляются с повторной проверкой, что не осталось «хвостов». Скрипт также проверяет SHA-256 переданного `pi.b64` перед запуском (при несовпадении завершается с кодом `2`, ничего не запуская).

Проверки включают:
- `verify-pi` (валидный, битый, отсутствующий, `PISEAL` файлы, ленивая проверка `pi.b64`, `PI_B64_PATH`, `--pi-file`);
- `keygen` C и Python, чтение чужих `.key` файлов, `0600` у файлов от C на POSIX, приоритет `--key-file` / `--key` / `PI_CIPHER_KEY` / keyring, предупреждения stderr;
- `enc`/`dec` текста (пустой, Unicode/π, многострочный с `\r\n`, 5000 символов) и бинарных данных разных длин (`0, 1, 44, 45, 46, 63, 64, 65, 4097`, невалидный UTF-8) во всех направлениях Python→C и C→Python, проверка формата visual и дефисов;
- `encf`/`decf`/`fileinfo` (пустые и бинарные файлы на границах `CHUNK_SIZE` и выше, `PIFILE` и `--visual`, отказ перезаписи без `-f` и перезапись с `-f`, отсутствие `.tmp-*` после ошибок, целостность прежнего выходного файла при ошибке `-f`);
- коды возврата `0`/`1`/`2` и отклонение чужих опций;
- keyring: Python `keyring.get_password` напрямую видит чанки и манифест, записанные C; Python CLI с подменёнными `KEYRING_SERVICE`/`KEYRING_USER` расшифровывает ключом, записанным C, и наоборот; `import-key`/`export-key`/`delete-key`/`keyring-info` совпадают по выводу и эффекту; повреждённый манифест и пропавший чанк; независимость разных `user_base` в одном `service` (включая коллизии WinVault); права `0600` у `export-key` на POSIX;
- **на Unix** дополнительно автоматически выполняется подтест с `PI_CIPHER_KEYRING=secret-tool`, если найден `shutil.which("secret-tool")` (даже для сборки с `libsecret`).

### 8.3 Прогон на Linux в Docker (в том числе headless Secret Service)

`tests/Dockerfile.linux` собирает Debian bookworm с `gcc`, `make`, `cmake`, `pkg-config`, `libsecret-1-dev`, `libsecret-tools`, `gnome-keyring`, `dbus`, `python3`, `python3-cryptography`, `python3-keyring`, `libasan8`, `libubsan1`.

> **Безопасность папок с ключами**: не монтируйте в тестовый контейнер корневую папку, где лежат ваши настоящие `.key`. Копируйте в контейнер только исходники `PI_C` и отдельные эталонные `pi_cipher.py` и `pi.b64` (через `docker cp` или отдельную чистую staging-папку).

```sh
docker build -t pi-cipher-linux-test -f tests/Dockerfile.linux tests
docker create --name pi-lin pi-cipher-linux-test sleep infinity
docker start pi-lin

# Чистая копия исходников (без .key и без каталогов сборки) и эталонов:
docker cp /path/to/PI_C pi-lin:/work/PI_C
docker cp /path/to/pi_cipher.py pi-lin:/tmp/ref_pi_cipher.py
docker cp /path/to/pi.b64 pi-lin:/tmp/ref_pi.b64
```

Для прогона без keyring достаточно:
`docker exec pi-lin bash -lc "cd /work/PI_C && USE_LIBSECRET=1 ./build.sh && python3 tests/cross_test.py --py-script /tmp/ref_pi_cipher.py --pi-b64 /tmp/ref_pi.b64 --c-bin ./pi-cipher --skip-keyring"`.

Для **полного keyring-теста в headless-контейнере** нужен D-Bus сессии, запущенный `gnome-keyring-daemon` с компонентом `secrets` и разблокированная (например, созданная незашифрованной в изолированном тестовом `HOME`) коллекция по умолчанию:
- запускайте всё внутри одной сессии `dbus-run-session -- bash -c '...'` с `export HOME=/tmp/testhome` и `eval $(echo -n "" | gnome-keyring-daemon --start --components=secrets)`;
- `gnome-keyring-daemon` при первом создании коллекции вызывает системный промптер `org.gnome.keyring.SystemPrompter` (обычно `gcr-prompter`, которому в контейнере без X11 не хватает дисплея). В изолированном тестовом контейнере с фиктивными секретами промпт можно обслужить маленьким Python-скриптом на `secretstorage`/`jeepney`, который регистрирует имя `org.gnome.keyring.SystemPrompter` на сессионной шине и отвечает на `BeginPrompting`/`PerformPrompt` через `GcrSecretExchange` (libgcr через `ctypes`), отвечая `'yes'` на confirm «Store passwords unencrypted?» и произвольным тестовым паролем на password-промпт. После создания незашифрованного keyring демон больше не показывает промптов на обычные операции;
- далее в этом же окружении (`DBUS_SESSION_BUS_ADDRESS`, `GNOME_KEYRING_CONTROL` экспортированы для `docker exec` или запуска теста) прогоняйте `test_vectors` и `cross_test.py` как для libsecret-сборки, так и для `USE_LIBSECRET=0` / `PI_USE_LIBSECRET=OFF`.

После тестов удалите контейнер целиком (`docker rm -f pi-lin`) — все тестовые ключи исчезнут вместе с ним.

### 8.4 Санитайзеры и строгие предупреждения

На Linux рекомендуется прогонять и проверку без единого предупреждения:

```sh
gcc -std=c99 -O2 -Wall -Wextra -Wpedantic -Werror -DPI_HAVE_LIBSECRET=1 \
    $(pkg-config --cflags libsecret-1) -Iinclude \
    src/main.c src/pi_base64.c src/pi_cipher.c src/pi_crypto.c src/pi_keyring.c src/pi_platform.c src/keyring_unix.c \
    -o /tmp/pi-ls $(pkg-config --libs libsecret-1)

gcc -std=c99 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude \
    src/main.c src/pi_base64.c src/pi_cipher.c src/pi_crypto.c src/pi_keyring.c src/pi_platform.c src/keyring_unix.c \
    -o /tmp/pi-st
```

Сборка с ASan + UBSan — через `cmake -B build-asan -DPI_ENABLE_SANITIZERS=ON` (см. 2.2). Если дочерний `secret-tool` не собран с ASan, проблем не возникает: подключаемые `libasan`/`libubsan` проверяют только сам бинарь `pi-cipher`.

### 8.5 Синтаксическая проверка macOS-ветки на не-Mac машине

Для проверки macOS-веток без macOS SDK достаточно временно подложить минимальные заголовки-заглушки **только объявлений** (`CoreFoundation/CoreFoundation.h`, `Security/Security.h`, `mach-o/dyld.h` — типы, прототипы и константы, используемые в `keyring_macos.c` и `pi_platform.c`) в отдельный временный каталог и передать его через `-I` до системных путей вместе с `-D__APPLE__`.

Код проверялся компилятором GCC 12 (`-c`) с флагами `-std=c99 -Wall -Wextra -Wpedantic -Werror -D__APPLE__` для `src/keyring_macos.c`, `src/pi_platform.c`, `src/pi_crypto.c`, `src/main.c`, ядра и `tests/test_vectors.c` — **все 8 единиц трансляции скомпилировались без предупреждений**. Заглушки хранились только во временной папке и после проверки удалены из проекта, чтобы не мешать реальной сборке. На реальном macOS сборка идёт штатно через CMake/`Makefile`/`build.sh` с системными SDK и `-framework Security -framework CoreFoundation`.

---

## 9. Статус проверки по платформам (честное описание покрытия)

| Платформа | Что проверено |
|---|---|
| **Windows 10/11 (x86-64)** | Полный прогон: `build.bat` (юнит-тесты), строгая сборка GCC с `-Werror` без предупреждений (повторно после последних правок: `test_vectors` — **273 проверки, 0 ошибок**), CMake + CTest, `Makefile` и `build.sh` под MSYS2. Сквозные тесты `cross_test.py` (повторно после последних правок) — **365 проверок, 0 провалов**, включая реальный Windows Credential Manager (`WinVault`) в обе стороны с Python `keyring` и полную очистку тестового сервиса. MSVC `cl` в `build.bat`/CMake поддерживается по коду, но на данной машине не установлен и отдельно не прогонялся. |
| **Linux (Debian 12 bookworm в Docker)** | Сборки GCC с `-std=c99 -Wall -Wextra -Wpedantic -Werror` (с `PI_HAVE_LIBSECRET=1` и без), CMake `PI_USE_LIBSECRET=ON/OFF` + `ctest`, `make all test USE_LIBSECRET=1/0`, `build.sh` `USE_LIBSECRET=1/0`. Юнит-тесты проходят (280 до очистки избыточного дубля в `test_base64`, после удаления 7 дублирующих аллокаций — 273, все без ошибок и без утечек). `cross_test.py` — **374 проверки, 0 провалов** на каждом из 8 собранных вариантов (`strict_ls`, `strict_st`, `cmake_ls`, `cmake_st`, `make_ls`, `make_st`, `bsh_ls`, `bsh_st`), включая подтест `PI_CIPHER_KEYRING=secret-tool` внутри сборок с `libsecret`: совместимость с Python `keyring` (SecretService) подтверждена на живом `gnome-keyring-daemon` 42.1 через D-Bus. Сборка CMake с `PI_ENABLE_SANITIZERS=ON` (`-fsanitize=address,undefined`) успешна, `ctest` проходит с включённым LeakSanitizer (`detect_leaks=1`); прогон всего `cross_test.py` под ASan с `abort_on_error=1` в контейнере выявил циклическую перезагрузку сигнального обработчика ASan (окружение Docker/ASan, а не код — с обычными опциями тот же путь отрабатывает с кодом 1 и без ошибок/утечек), поэтому полный `cross_test.py` с санитайзерами заявлен не как пройденный. |
| **macOS** | Только синтаксическая и codegen-проверка компилятором GCC (`-c`, без линковки Apple-фреймворков и без запуска) с `-Werror` для `keyring_macos.c`, `pi_platform.c` (`__APPLE__`), `pi_crypto.c` (`__APPLE__`), `main.c`, ядра и `test_vectors.c` с заглушками объявлений Apple SDK. **На реальном macOS не запускалось.** |
| **FreeBSD / OpenBSD / NetBSD** | Не запускалось на реальной системе. Используются только стандартные POSIX-механизмы (`fork`, `execvp`, `poll`, `readlink` не нужен — ветка `__APPLE__`/`__linux__` использует портативные пути) и функции, присутствующие во всех перечисленных BSD (`arc4random_buf`, `explicit_bzero`). Перед использованием проведите сборку `build.sh` или CMake и прогон тестов на целевой BSD. |

## 11. Проверка подлинности официальных сборок

Официальные бинарные файлы в разделе **Releases** подписаны мастер-ключом автора (`Ed25519`).

* **Публичный ключ автора:**
  ```text
  ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... pi-cipher-official-release
  ```
* **Отпечаток ключа (Fingerprint):** `SHA256:UOnOYvOw577aNa8+JKWKusjnBvP7rerlqKH8KkLixVI`
* **Файл ключа в репозитории:** [SIGNING_KEY.pub](SIGNING_KEY.pub)

### Быстрая проверка скачанного файла

**Windows (PowerShell):**
```powershell
"pi-cipher-author ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... pi-cipher-official-release" | Set-Content -Encoding Ascii allowed_signers
cmd /c "ssh-keygen -Y verify -f allowed_signers -I pi-cipher-author -n file -s pi-cipher.exe.sig < pi-cipher.exe"
```

**Linux / macOS / *BSD:**
```sh
echo "pi-cipher-author ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... pi-cipher-official-release" > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I pi-cipher-author -n file -s pi-cipher.sig < pi-cipher
```

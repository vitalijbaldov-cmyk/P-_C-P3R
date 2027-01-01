cmake_minimum_required(VERSION 3.15)
project(pi_cipher VERSION 4.1 LANGUAGES C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
if(NOT MSVC)
    set(CMAKE_C_EXTENSIONS OFF)
endif()

option(PI_USE_LIBSECRET "Linux/Unix: использовать libsecret-1 (через pkg-config); OFF — вызов secret-tool" ON)
option(PI_BUILD_TESTS "Собирать юнит-тесты test_vectors" ON)
option(PI_ENABLE_SANITIZERS "Включить AddressSanitizer и UndefinedBehaviorSanitizer (GCC/Clang)" OFF)

set(PI_CORE_SOURCES
    src/pi_base64.c
    src/pi_cipher.c
    src/pi_crypto.c
    src/pi_keyring.c
    src/pi_platform.c
)

if(WIN32)
    list(APPEND PI_CORE_SOURCES src/keyring_win.c)
elseif(APPLE)
    list(APPEND PI_CORE_SOURCES src/keyring_macos.c)
else()
    list(APPEND PI_CORE_SOURCES src/keyring_unix.c)
endif()

add_library(pi_core STATIC ${PI_CORE_SOURCES})
target_include_directories(pi_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")

if(WIN32)
    target_link_libraries(pi_core PUBLIC advapi32 bcrypt)
elseif(APPLE)
    find_library(SECURITY_FRAMEWORK Security REQUIRED)
    find_library(COREFOUNDATION_FRAMEWORK CoreFoundation REQUIRED)
    target_link_libraries(pi_core PUBLIC "${SECURITY_FRAMEWORK}" "${COREFOUNDATION_FRAMEWORK}")
else()
    set(_pi_use_libsecret OFF)
    if(PI_USE_LIBSECRET)
        find_package(PkgConfig QUIET)
        if(PkgConfig_FOUND)
            pkg_check_modules(LIBSECRET IMPORTED_TARGET libsecret-1)
            if(LIBSECRET_FOUND)
                set(_pi_use_libsecret ON)
            endif()
        endif()
    endif()
    if(_pi_use_libsecret)
        message(STATUS "Keyring: Secret Service через libsecret-1 (pkg-config)")
        target_compile_definitions(pi_core PRIVATE PI_HAVE_LIBSECRET=1)
        target_link_libraries(pi_core PUBLIC PkgConfig::LIBSECRET)
    else()
        message(STATUS "Keyring: Secret Service через внешний secret-tool (libsecret-tools)")
    endif()
    # Для платформ, где fork/exec требует отдельной библиотеки потоков/сокетов, обычно не нужно;
    # на FreeBSD/NetBSD при необходимости можно передать дополнительные библиотеки через LDFLAGS.
endif()

add_executable(pi-cipher src/main.c)
target_link_libraries(pi-cipher PRIVATE pi_core)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/pi.b64")
    add_custom_command(TARGET pi-cipher POST_BUILD
        COMMAND "${CMAKE_COMMAND}" -E copy_if_different
            "${CMAKE_CURRENT_SOURCE_DIR}/pi.b64"
            "$<TARGET_FILE_DIR:pi-cipher>/pi.b64"
        VERBATIM)
endif()

if(PI_BUILD_TESTS)
    enable_testing()
    add_executable(test_vectors tests/test_vectors.c)
    target_link_libraries(test_vectors PRIVATE pi_core)
    add_test(NAME test_vectors COMMAND test_vectors)
endif()

foreach(_t pi_core pi-cipher)
    if(MSVC)
        target_compile_options(${_t} PRIVATE /W4)
    else()
        target_compile_options(${_t} PRIVATE -Wall -Wextra -Wpedantic)
    endif()
endforeach()
if(PI_BUILD_TESTS)
    if(MSVC)
        target_compile_options(test_vectors PRIVATE /W4)
    else()
        target_compile_options(test_vectors PRIVATE -Wall -Wextra -Wpedantic)
    endif()
endif()
if(PI_ENABLE_SANITIZERS AND NOT MSVC)
    target_compile_options(pi_core PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer -g)
    target_link_options(pi_core INTERFACE -fsanitize=address,undefined)
endif()

install(TARGETS pi-cipher RUNTIME DESTINATION bin)

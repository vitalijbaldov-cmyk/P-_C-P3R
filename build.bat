@echo off
rem Build script for pi-cipher on Windows (MSVC cl or MinGW/MSYS2 gcc, clang).
rem Usage:
rem   build.bat            - build pi-cipher.exe and run test_vectors.exe
rem   build.bat -g -O0     - pass extra flags to the compiler
setlocal EnableExtensions

cd /d "%~dp0"

set "CORE_SRC=src\pi_base64.c src\pi_cipher.c src\pi_crypto.c src\pi_keyring.c src\pi_platform.c src\keyring_win.c"
set "INC=-Iinclude"
if not exist build mkdir build

set "CC=%PI_CC%"
if defined CC goto :check_cc_type

where gcc >nul 2>nul
if not errorlevel 1 (
    set "CC=gcc"
    goto :gcc_mode
)
if exist "C:\msys64\ucrt64\bin\gcc.exe" (
    set "PATH=C:\msys64\ucrt64\bin;%PATH%"
    set "CC=C:\msys64\ucrt64\bin\gcc.exe"
    goto :gcc_mode
)
if exist "C:\msys64\mingw64\bin\gcc.exe" (
    set "PATH=C:\msys64\mingw64\bin;%PATH%"
    set "CC=C:\msys64\mingw64\bin\gcc.exe"
    goto :gcc_mode
)
where clang >nul 2>nul
if not errorlevel 1 (
    set "CC=clang"
    goto :gcc_mode
)
where cl >nul 2>nul
if not errorlevel 1 goto :msvc

echo [ERROR] C compiler not found. Install MSVC Build Tools, MSYS2 (ucrt64) or clang,
echo or set PI_CC environment variable to the compiler path.
exit /b 1

:check_cc_type
if /I "%CC%"=="cl" goto :msvc
if /I "%CC%"=="cl.exe" goto :msvc

:gcc_mode
echo [BUILD] Compiler (GCC/Clang driver): %CC%
"%CC%" -std=c99 -O2 -Wall -Wextra -Wpedantic %INC% src\main.c %CORE_SRC% -o pi-cipher.exe -static -ladvapi32 -lbcrypt %*
if errorlevel 1 goto :fail

"%CC%" -std=c99 -O2 -Wall -Wextra -Wpedantic %INC% tests\test_vectors.c %CORE_SRC% -o build\test_vectors.exe -static -ladvapi32 -lbcrypt %*
if errorlevel 1 goto :fail

echo [TEST] Running build\test_vectors.exe ...
build\test_vectors.exe
if errorlevel 1 goto :fail

echo [OK] Built: %CD%\pi-cipher.exe
exit /b 0

:msvc
echo [BUILD] Compiler: MSVC cl.exe
if not exist build mkdir build
cl /nologo /std:c11 /O2 /W4 /MT /utf-8 /Iinclude src\main.c %CORE_SRC% /Fe:pi-cipher.exe /Fo:build\ /link advapi32.lib bcrypt.lib
if errorlevel 1 goto :fail

cl /nologo /std:c11 /O2 /W4 /MT /utf-8 /Iinclude tests\test_vectors.c %CORE_SRC% /Fe:build\test_vectors.exe /Fo:build\tv_ /link advapi32.lib bcrypt.lib
if errorlevel 1 goto :fail

build\test_vectors.exe
if errorlevel 1 goto :fail

echo [OK] Built: %CD%\pi-cipher.exe
exit /b 0

:fail
echo [ERROR] Build or tests failed.
exit /b 1

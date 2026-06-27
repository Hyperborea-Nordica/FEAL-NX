@echo off
REM Test script for FEAL-NX encryption utility

if not exist fealnx.exe (
    echo Error: fealnx.exe not found. Please build the project first.
    echo Run: build.bat
    exit /b 1
)

echo ========================================
echo FEAL-NX Encryption Test
echo ========================================
echo.

echo Step 1: Creating test file...
echo This is a test message for FEAL-NX encryption! > test_plain.txt
echo Additional line with some data. >> test_plain.txt
echo.

echo Step 2: Encrypting test file...
fealnx.exe -e -k 0123456789abcdef0123456789abcdef -i test_plain.txt -o test_cipher.bin
if %ERRORLEVEL% NEQ 0 (
    echo Encryption failed!
    exit /b 1
)
echo.

echo Step 3: Decrypting test file...
fealnx.exe -d -k 0123456789abcdef0123456789abcdef -i test_cipher.bin -o test_decrypted.txt
if %ERRORLEVEL% NEQ 0 (
    echo Decryption failed!
    exit /b 1
)
echo.

echo Step 4: Comparing files...
fc /B test_plain.txt test_decrypted.txt >nul 2>&1
if %ERRORLEVEL% EQU 0 (
    echo.
    echo ========================================
    echo SUCCESS: Encryption and decryption work correctly!
    echo ========================================
) else (
    echo.
    echo ========================================
    echo FAILED: Decrypted file doesn't match original!
    echo ========================================
    exit /b 1
)


@echo off
REM Build script for FEAL-NX encryption utility on Windows

echo Building FEAL-NX encryption utility...
gcc -Wall -Wextra -O2 -std=c99 -x c -c FEALNX.C -o FEALNX.o
gcc -Wall -Wextra -O2 -std=c99 -c main.c -o main.o
gcc -Wall -Wextra -O2 -std=c99 -o fealnx.exe FEALNX.o main.o

if %ERRORLEVEL% EQU 0 (
    echo Build successful! Created fealnx.exe
) else (
    echo Build failed!
    exit /b 1
)


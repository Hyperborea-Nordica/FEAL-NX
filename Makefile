# Makefile for FEAL-NX encryption utility
# For Windows with MinGW GCC

CC = gcc
CFLAGS = -Wall -Wextra -O2 -std=c99
TARGET = fealnx.exe
SOURCES = main.c FEALNX.C
OBJECTS = $(SOURCES:.C=.o)

.PHONY: all clean test

all: $(TARGET)

$(TARGET): $(OBJECTS)
	$(CC) $(CFLAGS) -o $(TARGET) $(OBJECTS)

main.o: main.c fealnx.h
	$(CC) $(CFLAGS) -c main.c -o main.o

FEALNX.o: FEALNX.C fealnx.h
	$(CC) $(CFLAGS) -c FEALNX.C -o FEALNX.o

clean:
	rm -f $(TARGET) $(OBJECTS) test_plain.txt test_cipher.bin test_decrypted.txt

test: $(TARGET)
	@echo Creating test file...
	@echo "This is a test message for FEAL-NX encryption!" > test_plain.txt
	@echo Encrypting test file...
	./$(TARGET) -e -k 0123456789abcdef0123456789abcdef -i test_plain.txt -o test_cipher.bin
	@echo Decrypting test file...
	./$(TARGET) -d -k 0123456789abcdef0123456789abcdef -i test_cipher.bin -o test_decrypted.txt
	@echo Comparing original and decrypted files...
	@if cmp -s test_plain.txt test_decrypted.txt; then \
		echo "SUCCESS: Encryption and decryption work correctly!"; \
	else \
		echo "FAILED: Decrypted file doesn't match original!"; \
	fi


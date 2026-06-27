/* main.c - CLI interface for FEAL-NX encryption utility
 * 
 * Usage:
 *   fealnx -e|-d -k <key> -i <input_file> -o <output_file>
 *   fealnx -h (show help)
 * 
 * Options:
 *   -e, --encrypt    Encrypt input file
 *   -d, --decrypt    Decrypt input file
 *   -k, --key        Encryption key (16 bytes hex string, 32 hex chars)
 *   -i, --input      Input file path
 *   -o, --output     Output file path
 *   -h, --help       Show this help message
 *   -r, --rounds     Number of rounds (default: 32)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stddef.h>
#ifdef _WIN32
#include <io.h>
#endif
#include "fealnx.h"

#define BLOCK_SIZE 8
#define KEY_SIZE 16

void print_help(const char *prog_name) {
    printf("FEAL-NX Encryption/Decryption Utility\n");
    printf("======================================\n\n");
    printf("Usage:\n");
    printf("  %s -e|-d -k <key> -i <input_file> -o <output_file> [options]\n\n", prog_name);
    printf("Options:\n");
    printf("  -e, --encrypt    Encrypt input file\n");
    printf("  -d, --decrypt    Decrypt input file\n");
    printf("  -k, --key        Encryption key (32 hex characters = 16 bytes)\n");
    printf("  -i, --input      Input file path\n");
    printf("  -o, --output     Output file path\n");
    printf("  -r, --rounds     Number of rounds (default: 32)\n");
    printf("  -h, --help       Show this help message\n\n");
    printf("Examples:\n");
    printf("  %s -e -k 0123456789abcdef0123456789abcdef -i plain.txt -o cipher.bin\n", prog_name);
    printf("  %s -d -k 0123456789abcdef0123456789abcdef -i cipher.bin -o decrypted.txt\n\n", prog_name);
}

int hex_char_to_int(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int hex_string_to_bytes(const char *hex, unsigned char *bytes, int max_bytes) {
    int len = strlen(hex);
    if (len % 2 != 0 || len / 2 > max_bytes) {
        return -1;
    }
    
    for (int i = 0; i < len / 2; i++) {
        int high = hex_char_to_int(hex[i * 2]);
        int low = hex_char_to_int(hex[i * 2 + 1]);
        if (high < 0 || low < 0) {
            return -1;
        }
        bytes[i] = (unsigned char)((high << 4) | low);
    }
    return len / 2;
}

int process_file(const char *input_file, const char *output_file, 
                 KeyScheduleType ks, int mode) {
    FILE *fin, *fout;
    DataBlockType input_block, output_block;
    size_t bytes_read;
    unsigned long file_size = 0;
    unsigned long encrypted_size = 0;
    
    fin = fopen(input_file, "rb");
    if (!fin) {
        fprintf(stderr, "Error: Cannot open input file '%s'\n", input_file);
        return 1;
    }
    
    fout = fopen(output_file, "wb");
    if (!fout) {
        fprintf(stderr, "Error: Cannot create output file '%s'\n", output_file);
        fclose(fin);
        return 1;
    }
    
    if (mode == 0) {
        /* Encryption: Get file size first */
        fseek(fin, 0, SEEK_END);
        file_size = (unsigned long)ftell(fin);
        fseek(fin, 0, SEEK_SET);
        
        /* Write file size as first 8 bytes (encrypted as a block) */
        /* Store size in first 4 bytes, little-endian format, rest zeros */
        memset(input_block, 0, BLOCK_SIZE);
        input_block[0] = (unsigned char)(file_size & 0xFF);
        input_block[1] = (unsigned char)((file_size >> 8) & 0xFF);
        input_block[2] = (unsigned char)((file_size >> 16) & 0xFF);
        input_block[3] = (unsigned char)((file_size >> 24) & 0xFF);
        Encrypt(ks, input_block, output_block);
        fwrite(output_block, 1, BLOCK_SIZE, fout);
        encrypted_size = BLOCK_SIZE;
    }
    
    unsigned long original_size = 0;
    DataBlockType size_block;
    
    if (mode == 1) {
        /* Decryption: Read file size from first block */
        if (fread(input_block, 1, BLOCK_SIZE, fin) != BLOCK_SIZE) {
            fprintf(stderr, "Error: Cannot read size block from encrypted file\n");
            fclose(fin);
            fclose(fout);
            return 1;
        }
        Decrypt(ks, input_block, size_block);
        /* Read size from first 4 bytes, little-endian format */
        original_size = (unsigned long)size_block[0] |
                       ((unsigned long)size_block[1] << 8) |
                       ((unsigned long)size_block[2] << 16) |
                       ((unsigned long)size_block[3] << 24);
        /* Check if size is reasonable */
        if (original_size > 100 * 1024 * 1024) {
            fprintf(stderr, "Error: Invalid file size read from encrypted file: %lu\n", original_size);
            fprintf(stderr, "This usually indicates a decryption error or wrong key.\n");
            fclose(fin);
            fclose(fout);
            return 1;
        }
    }
    
    while ((bytes_read = fread(input_block, 1, BLOCK_SIZE, fin)) > 0) {
        if (bytes_read < BLOCK_SIZE && mode == 0) {
            /* Pad the last block if necessary (encryption) */
            memset(input_block + bytes_read, 0, BLOCK_SIZE - bytes_read);
        }
        
        if (mode == 0) {
            /* Encrypt */
            Encrypt(ks, input_block, output_block);
            fwrite(output_block, 1, BLOCK_SIZE, fout);
            encrypted_size += BLOCK_SIZE;
        } else {
            /* Decrypt */
            Decrypt(ks, input_block, output_block);
            /* For the last block, only write the bytes that belong to original file */
            if (original_size > 0) {
                unsigned long written_so_far = ftell(fout);
                if (written_so_far < original_size) {
                    size_t to_write = BLOCK_SIZE;
                    if (written_so_far + to_write > original_size) {
                        to_write = (size_t)(original_size - written_so_far);
                    }
                    fwrite(output_block, 1, to_write, fout);
                    if (written_so_far + to_write >= original_size) {
                        break;  /* Done, no need to read more */
                    }
                } else {
                    break;
                }
            } else {
                fwrite(output_block, 1, BLOCK_SIZE, fout);
            }
        }
    }
    
    if (ferror(fin)) {
        fprintf(stderr, "Error: Read error from input file\n");
        fclose(fin);
        fclose(fout);
        return 1;
    }
    
    fclose(fin);
    fclose(fout);
    
    if (mode == 0) {
        printf("Processed file: %lu bytes original, %lu bytes encrypted\n", 
               file_size, encrypted_size);
    } else {
        printf("Processed file: %lu bytes decrypted\n", original_size);
    }
    return 0;
}

int main(int argc, char *argv[]) {
    int encrypt_mode = -1;  /* -1 = not set, 0 = encrypt, 1 = decrypt */
    char *key_hex = NULL;
    char *input_file = NULL;
    char *output_file = NULL;
    int rounds = 32;  /* Default number of rounds */
    unsigned char key[KEY_SIZE];
    int key_bytes;
    KeyScheduleType ks;
    
    /* Parse command line arguments */
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-e") == 0 || strcmp(argv[i], "--encrypt") == 0) {
            encrypt_mode = 0;
        } else if (strcmp(argv[i], "-d") == 0 || strcmp(argv[i], "--decrypt") == 0) {
            encrypt_mode = 1;
        } else if (strcmp(argv[i], "-k") == 0 || strcmp(argv[i], "--key") == 0) {
            if (i + 1 < argc) {
                key_hex = argv[++i];
            } else {
                fprintf(stderr, "Error: -k requires a key value\n");
                return 1;
            }
        } else if (strcmp(argv[i], "-i") == 0 || strcmp(argv[i], "--input") == 0) {
            if (i + 1 < argc) {
                input_file = argv[++i];
            } else {
                fprintf(stderr, "Error: -i requires an input file path\n");
                return 1;
            }
        } else if (strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--output") == 0) {
            if (i + 1 < argc) {
                output_file = argv[++i];
            } else {
                fprintf(stderr, "Error: -o requires an output file path\n");
                return 1;
            }
        } else if (strcmp(argv[i], "-r") == 0 || strcmp(argv[i], "--rounds") == 0) {
            if (i + 1 < argc) {
                rounds = atoi(argv[++i]);
                if (rounds < 1 || rounds > 256) {
                    fprintf(stderr, "Error: Rounds must be between 1 and 256\n");
                    return 1;
                }
            } else {
                fprintf(stderr, "Error: -r requires a number of rounds\n");
                return 1;
            }
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_help(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Error: Unknown option '%s'\n", argv[i]);
            fprintf(stderr, "Use -h for help\n");
            return 1;
        }
    }
    
    /* Validate required parameters */
    if (encrypt_mode == -1) {
        fprintf(stderr, "Error: Must specify -e (encrypt) or -d (decrypt)\n");
        return 1;
    }
    
    if (!key_hex) {
        fprintf(stderr, "Error: Encryption key is required (-k)\n");
        return 1;
    }
    
    if (!input_file) {
        fprintf(stderr, "Error: Input file is required (-i)\n");
        return 1;
    }
    
    if (!output_file) {
        fprintf(stderr, "Error: Output file is required (-o)\n");
        return 1;
    }
    
    /* Convert hex key to bytes */
    key_bytes = hex_string_to_bytes(key_hex, key, KEY_SIZE);
    if (key_bytes != KEY_SIZE) {
        if (strlen(key_hex) != 32) {
            fprintf(stderr, "Error: Key must be exactly 32 hex characters (16 bytes)\n");
            fprintf(stderr, "Got: %lu characters\n", (unsigned long)strlen(key_hex));
        } else {
            fprintf(stderr, "Error: Invalid hex characters in key\n");
        }
        return 1;
    }
    
    /* Create key schedule */
    ks = NewKeySchedule(rounds, key);
    if (!ks) {
        fprintf(stderr, "Error: Failed to create key schedule (memory allocation failed)\n");
        return 1;
    }
    
    /* Process the file */
    printf("%s file '%s' -> '%s'\n", 
           encrypt_mode == 0 ? "Encrypting" : "Decrypting", 
           input_file, output_file);
    printf("Key: %s\n", key_hex);
    printf("Rounds: %d\n", rounds);
    
    int result = process_file(input_file, output_file, ks, encrypt_mode);
    
    /* Clean up */
    free(ks);
    
    if (result == 0) {
        printf("Operation completed successfully.\n");
    }
    
    return result;
}


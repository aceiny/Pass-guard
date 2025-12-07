#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "utils.h"
#include "messages.h"
#include "encryption.h"

/*
Helpers to print data in hexadecimal format.
usefull with binary data 
*/
void print_hex(unsigned char *data, int len) {
    for (int i = 0; i < len; i++)
        printf("%02x", data[i]);
    printf("\n");
}

void bytes_to_hex(const unsigned char *bytes, int byte_len, char *hex_str) {
    const char hex_chars[] = "0123456789abcdef";
    for (int i = 0; i < byte_len; i++) {
        hex_str[i * 2]     = hex_chars[(bytes[i] >> 4) & 0x0F];
        hex_str[i * 2 + 1] = hex_chars[bytes[i] & 0x0F];
    }
    hex_str[byte_len * 2] = '\0'; 
}

int hex_to_bytes(const char *hex_str, unsigned char *bytes, int byte_len) {
    for (int i = 0; i < byte_len; i++) {
        sscanf(&hex_str[i * 2], "%2hhx", &bytes[i]);
    }
    return byte_len;
}


int create_master_password(char* master_password) {
    printf("%s", get_message(CREATE_MASTER_PASSWORD));
    if (fgets(master_password, 256, stdin) == NULL) return 0;
    master_password[strcspn(master_password, "\n")] = '\0'; // remove newline
    
    if (strlen(master_password) < 4) {
        printf("%s", get_message(PASSWORD_TOO_SHORT));
        return 0;
    }
    
    return 1;
}

int get_master_password(char* master_password) {
    printf("%s", get_message(ENTRE_MASTER_PASSWORD));
    if (fgets(master_password, 256, stdin) == NULL) return 0;
    master_password[strcspn(master_password, "\n")] = '\0'; // remove newline
    return 1;
}

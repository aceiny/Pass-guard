#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <openssl/rand.h>
#include <openssl/evp.h>
#include "messages.h"
#include "file_io.h"
#include "utils.h"
#include "encryption.h"

int check_vault_file_exists(){
    FILE *file = fopen(FILE_VAULT_PATH, "rb");
    if (file == NULL) {
        return 0;
    }
    fclose(file);
    return 1;
}
int check_master_file_exists(){
    FILE *file = fopen(FILE_MASTER_SALT_PATH, "rb");
    if (file == NULL) {
        return 0;
    }
    fclose(file);
    return 1;
}
FILE* open_vault_file(){
    FILE *file = fopen(FILE_VAULT_PATH, "ab+");
    if (file == NULL) {
        perror(get_message(FILE_OPEN_FAILED));
        return NULL;
    }
    return file;
}

void init_file(){
    FILE *file = fopen(FILE_VAULT_PATH, "ab+");
    if (file == NULL) {
        perror(get_message(INIT_FILE_FAILED));
        exit(1);
    }
    fclose(file);
}
void init_master_file(const char *master_password){
    FILE *file = fopen(FILE_MASTER_SALT_PATH, "wb");
    if (file == NULL) {
        perror(get_message(INIT_FILE_FAILED));
        exit(1);
    }
    // Generate and store random salt for master password
    unsigned char master_salt[16];
    RAND_bytes(master_salt, 16);
    // Convert to hex for storage
    char master_salt_hex[33];
    bytes_to_hex(master_salt, 16, master_salt_hex);
    
    // Derive key from master password
    unsigned char key[32];
    if (!PKCS5_PBKDF2_HMAC(master_password, strlen(master_password), 
                           master_salt, 16, 100000, EVP_sha256(), 32, key)) {
        fprintf(stderr, get_message(KEY_DERIVATION_FAILED));
        fclose(file);
        exit(1);
    }
    
    // Generate IV for verification string
    unsigned char iv[16];
    RAND_bytes(iv, 16);
    
    // Encrypt verification string
    const char *verification_text = "PassGuard_Verification_2025";
    unsigned char cipherText[128];
    int cipherLen = encrypt((unsigned char *)verification_text, 
                           strlen(verification_text), key, iv, cipherText);
    
    if (cipherLen <= 0) {
        fprintf(stderr, "Encryption failed\n");
        fclose(file);
        exit(1);
    }
    
    // Convert to hex for storage
    char iv_hex[33];
    char cipher_hex[256];
    bytes_to_hex(iv, 16, iv_hex);
    bytes_to_hex(cipherText, cipherLen, cipher_hex);
    
    // Write to file: SALT, IV, CIPHER
    fprintf(file, "SALT:%s\n", master_salt_hex);
    fprintf(file, "IV:%s\n", iv_hex);
    fprintf(file, "CIPHER:%s\n", cipher_hex);

    // Set file permissions to read/write for owner only
    chmod(FILE_MASTER_SALT_PATH, S_IRUSR | S_IWUSR);

    fclose(file);
}

int read_master_salt(unsigned char *salt) {
    FILE *file = fopen(FILE_MASTER_SALT_PATH, "rb");
    if (!file) return 0;

    char line[128];
    if (fgets(line, sizeof(line), file) == NULL) {
        fclose(file);
        return 0;
    }
    fclose(file);

    // line should be "SALT:<hex>\n"
    if (strncmp(line, "SALT:", 5) != 0) {
        return 0; // invalid format
    }

    char *hex_str = line + 5; // skip "SALT:"
    hex_str[strcspn(hex_str, "\n")] = '\0'; // remove newline

    hex_to_bytes(hex_str, salt, 16);

    return 1;
}

int derive_master_key(const char *master_password, unsigned char *key) {
    unsigned char salt[16];
    if (!read_master_salt(salt)) {
        return 0;
    }
    
    if (!PKCS5_PBKDF2_HMAC(master_password, strlen(master_password), 
                           salt, 16, 100000, EVP_sha256(), 32, key)) {
        return 0;
    }
    
    return 1;
}

int verify_master_password(const char *master_password) {
    FILE *file = fopen(FILE_MASTER_SALT_PATH, "rb");
    if (!file) return 0;

    char salt_line[128], iv_line[128], cipher_line[512];
    
    // Read SALT line
    if (fgets(salt_line, sizeof(salt_line), file) == NULL) {
        fclose(file);
        return 0;
    }
    
    // Read IV line
    if (fgets(iv_line, sizeof(iv_line), file) == NULL) {
        fclose(file);
        return 0;
    }
    
    // Read CIPHER line
    if (fgets(cipher_line, sizeof(cipher_line), file) == NULL) {
        fclose(file);
        return 0;
    }
    fclose(file);

    // Parse lines
    if (strncmp(salt_line, "SALT:", 5) != 0 || 
        strncmp(iv_line, "IV:", 3) != 0 || 
        strncmp(cipher_line, "CIPHER:", 7) != 0) {
        return 0;
    }

    // Extract hex strings
    char *salt_hex = salt_line + 5;
    char *iv_hex = iv_line + 3;
    char *cipher_hex = cipher_line + 7;
    
    salt_hex[strcspn(salt_hex, "\n")] = '\0';
    iv_hex[strcspn(iv_hex, "\n")] = '\0';
    cipher_hex[strcspn(cipher_hex, "\n")] = '\0';

    // Convert hex to bytes
    unsigned char salt[16], iv[16], cipherText[128];
    hex_to_bytes(salt_hex, salt, 16);
    hex_to_bytes(iv_hex, iv, 16);
    int cipherLen = strlen(cipher_hex) / 2;
    hex_to_bytes(cipher_hex, cipherText, cipherLen);

    // Derive key from provided password
    unsigned char key[32];
    if (!PKCS5_PBKDF2_HMAC(master_password, strlen(master_password), 
                           salt, 16, 100000, EVP_sha256(), 32, key)) {
        return 0;
    }

    // Try to decrypt
    unsigned char decrypted[128];
    int decryptedLen = decrypt(cipherText, cipherLen, key, iv, decrypted);
    
    if (decryptedLen <= 0) {
        return 0; // Decryption failed - wrong password
    }
    
    decrypted[decryptedLen] = '\0';
    
    // Verify the decrypted text matches
    const char *expected = "PassGuard_Verification_2025";
    return strcmp((char *)decrypted, expected) == 0;
}

int save_entry(VaultFileEntry *entry) {
    FILE *file = open_vault_file();
    if (!file) return 0;
    fprintf(file, "Service     : %s\n", entry->service);
    fprintf(file, "Identifier  : %s\n", entry->identifier);
    fprintf(file, "Password    : %s\n", entry->password);
    fprintf(file, "IV          : %s\n", entry->iv);
    fprintf(file, "Salt        : %s\n", entry->salt);
    fprintf(file, "-----------------------------------------------------------------------------------------------------------\n");
    fclose(file);
    return 1;
}

int read_all_entries(VaultFileEntry *entries, int max_entries) {
    FILE *file = fopen(FILE_VAULT_PATH, "rb");
    if (!file) return 0;
    
    int count = 0;
    char line[512];
    
    while (count < max_entries && fgets(line, sizeof(line), file) != NULL) {
        // Parse "Service     : value"
        if (strncmp(line, "Service     : ", 14) == 0) {
            strncpy(entries[count].service, line + 14, sizeof(entries[count].service) - 1);
            entries[count].service[strcspn(entries[count].service, "\n")] = '\0';
            
            // Read Identifier
            if (fgets(line, sizeof(line), file) != NULL && 
                strncmp(line, "Identifier  : ", 14) == 0) {
                strncpy(entries[count].identifier, line + 14, sizeof(entries[count].identifier) - 1);
                entries[count].identifier[strcspn(entries[count].identifier, "\n")] = '\0';
            }
            
            // Read Password (encrypted hex)
            if (fgets(line, sizeof(line), file) != NULL && 
                strncmp(line, "Password    : ", 14) == 0) {
                strncpy(entries[count].password, line + 14, sizeof(entries[count].password) - 1);
                entries[count].password[strcspn(entries[count].password, "\n")] = '\0';
            }
            
            // Read IV
            if (fgets(line, sizeof(line), file) != NULL && 
                strncmp(line, "IV          : ", 14) == 0) {
                strncpy(entries[count].iv, line + 14, sizeof(entries[count].iv) - 1);
                entries[count].iv[strcspn(entries[count].iv, "\n")] = '\0';
            }
            
            // Read Salt
            if (fgets(line, sizeof(line), file) != NULL && 
                strncmp(line, "Salt        : ", 14) == 0) {
                strncpy(entries[count].salt, line + 14, sizeof(entries[count].salt) - 1);
                entries[count].salt[strcspn(entries[count].salt, "\n")] = '\0';
            }
            
            // Skip separator line
            fgets(line, sizeof(line), file);
            
            count++;
        }
    }
    
    fclose(file);
    return count;
}

int get_entry_count() {
    FILE *file = fopen(FILE_VAULT_PATH, "rb");
    if (!file) return 0;
    
    int count = 0;
    char line[512];
    
    while (fgets(line, sizeof(line), file) != NULL) {
        if (strncmp(line, "Service     : ", 14) == 0) {
            count++;
        }
    }
    
    fclose(file);
    return count;
}
#include <stdio.h> 
#include <string.h>
#include <openssl/rand.h>
#include <openssl/evp.h>
#include "password.h"
#include "messages.h"
#include "encryption.h"
#include "file_io.h"
#include "utils.h"

// static PasswordEntry vault[MAX_MEMORY_ENTRIES];
static mem_count_t total_entries = 0;

// int is_vault_full(){
//     if(total_entries >= MAX_MEMORY_ENTRIES){
//         return 1;
//     }
//     return 0;
// }

int is_vault_empty(){
    if(total_entries == 0){
        return 1;
    }
    return 0;
}

void add_entry(PasswordEntry password , char *master_password , unsigned char *master_salt){
    unsigned char cipherText[128];
    unsigned char key[32];
    
    // Derive key from master password
    if (!PKCS5_PBKDF2_HMAC(master_password, strlen(master_password), 
                           master_salt, 16, 100000, EVP_sha256(), 32, key)) {
        printf("%s", get_message(KEY_DERIVATION_FAILED));
        return;
    }

    // Generate random IV
    unsigned char iv[16];
    RAND_bytes(iv, 16);

    // Encrypt the password
    int passwordLen = strlen((char *)password.password);
    int cipherTextLen = encrypt((unsigned char *)password.password, passwordLen, key, iv, cipherText);
    
    if (cipherTextLen <= 0) {
        printf("%s", get_message(ENCRYPTION_FAILED));
        return;
    }
    
    
    // Convert to hex for storage
    char cipherPassword_hex[256];
    char iv_hex[33];
    char salt_hex[33];
    bytes_to_hex(cipherText, cipherTextLen, cipherPassword_hex);
    bytes_to_hex(iv, 16, iv_hex);
    bytes_to_hex(master_salt, 16, salt_hex);

    //Create vault file entry
    VaultFileEntry entry;
    strncpy(entry.service, password.service, sizeof(entry.service) - 1);
    entry.service[sizeof(entry.service) - 1] = '\0';
    strncpy(entry.identifier, password.identifier, sizeof(entry.identifier) - 1);
    entry.identifier[sizeof(entry.identifier) - 1] = '\0';
    strncpy(entry.password, cipherPassword_hex, sizeof(entry.password) - 1);
    entry.password[sizeof(entry.password) - 1] = '\0';
    strncpy(entry.iv, iv_hex, sizeof(entry.iv) - 1);
    entry.iv[sizeof(entry.iv) - 1] = '\0';
    strncpy(entry.salt, salt_hex, sizeof(entry.salt) - 1);
    entry.salt[sizeof(entry.salt) - 1] = '\0';

    //Save entry to vault file
    if (save_entry(&entry)) {
        printf("%s", get_message(ENTRY_ADD_SUCCESS));
        total_entries++;
    } else {
        printf("%s", get_message(ENTRY_ADD_FAILED));
    }
}

void list_entries_decrypted(const char *master_password, unsigned char *master_salt) {
    int entry_count = get_entry_count();
    
    if (entry_count == 0) {
        printf("%s", get_message(NO_ENTRIES_STORED));
        return;
    }
    
    VaultFileEntry *entries = malloc(entry_count * sizeof(VaultFileEntry));
    if (!entries) {
        printf("Memory allocation failed\n");
        return;
    }
    
    int read_count = read_all_entries(entries, entry_count);
    
    // Derive key from master password
    unsigned char key[32];
    if (!PKCS5_PBKDF2_HMAC(master_password, strlen(master_password), 
                           master_salt, 16, 100000, EVP_sha256(), 32, key)) {
        printf("%s", get_message(KEY_DERIVATION_FAILED));
        free(entries);
        return;
    }
    
    printf("%s", get_message(LISTING_ENTRIES));
    
    for (int i = 0; i < read_count; i++) {
        // Convert hex to bytes
        unsigned char cipher[256];
        unsigned char iv[16];
        int cipherLen = strlen(entries[i].password) / 2;
        
        hex_to_bytes(entries[i].password, cipher, cipherLen);
        hex_to_bytes(entries[i].iv, iv, 16);
        
        // Decrypt password
        unsigned char decrypted[256];
        int decryptedLen = decrypt(cipher, cipherLen, key, iv, decrypted);
        
        if (decryptedLen > 0) {
            decrypted[decryptedLen] = '\0';
            printf("[%d] Service: %-20s | Identifier: %s\n", 
                   i + 1, entries[i].service, entries[i].identifier);
        }
    }
    printf("\n");
    
    free(entries);
}

void view_entry(int entry_number, const char *master_password, unsigned char *master_salt) {
    int entry_count = get_entry_count();
    
    if (entry_count == 0) {
        printf("%s", get_message(NO_ENTRIES_STORED));
        return;
    }
    
    if (entry_number < 1 || entry_number > entry_count) {
        printf("%s", get_message(ENTRY_NOT_FOUND));
        return;
    }
    
    VaultFileEntry *entries = malloc(entry_count * sizeof(VaultFileEntry));
    if (!entries) {
        printf("Memory allocation failed\n");
        return;
    }
    
    int read_count = read_all_entries(entries, entry_count);
    
    if (entry_number > read_count) {
        printf("%s", get_message(ENTRY_NOT_FOUND));
        free(entries);
        return;
    }
    
    VaultFileEntry *entry = &entries[entry_number - 1];
    
    // Derive key from master password
    unsigned char key[32];
    if (!PKCS5_PBKDF2_HMAC(master_password, strlen(master_password), 
                           master_salt, 16, 100000, EVP_sha256(), 32, key)) {
        printf("%s", get_message(KEY_DERIVATION_FAILED));
        free(entries);
        return;
    }
    
    // Convert hex to bytes
    unsigned char cipher[256];
    unsigned char iv[16];
    int cipherLen = strlen(entry->password) / 2;
    
    hex_to_bytes(entry->password, cipher, cipherLen);
    hex_to_bytes(entry->iv, iv, 16);
    
    // Decrypt password
    unsigned char decrypted[256];
    int decryptedLen = decrypt(cipher, cipherLen, key, iv, decrypted);
    
    if (decryptedLen <= 0) {
        printf("%s", get_message(DECRYPTION_FAILED));
        free(entries);
        return;
    }
    
    decrypted[decryptedLen] = '\0';
    
    printf("%s", get_message(ENTRY_DETAILS_HEADER));
    printf(get_message(DISPLAY_SERVICE), entry->service);
    printf(get_message(DISPLAY_IDENTIFIER), entry->identifier);
    printf(get_message(DISPLAY_PASSWORD), decrypted);
    printf("\n");
    
    free(entries);
}

void list_entries(void){
    if(is_vault_empty()){
        printf("%s", get_message(NO_ENTRIES_STORED));
        return; 
    }
    printf("%s", get_message(LISTING_ENTRIES));
    for (mem_count_t i = 0; i < total_entries; i++)
    {
        // printf("[%u] Service: %s | Identifier: %s\n",
        //        (unsigned int)i,
        //        vault[i].service,
        //        vault[i].identifier
        //     );
    }
    
}
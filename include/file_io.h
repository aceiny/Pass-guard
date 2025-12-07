#ifndef FILEIO_H
#define FILEIO_H
#include <stdint.h>
#include "password.h"

#define FILE_VAULT_NAME "vault.dat"
#define FILE_VAULT_PATH "./data/vault.dat" 
#define FILE_MASTER_PASSWORD_NAME "master.dat"
#define FILE_MASTER_SALT_PATH "./data/master.dat"
typedef struct {
    char service[MAX_SERVICE_NAME_SIZE];
    char identifier[MAX_IDENTIFIER_SIZE];
    char password[MAX_PASSWORD_SIZE * 2]; // Hex representation
    char iv[33]; // 32 chars + null terminator
    char salt[33]; // 32 chars + null terminator
} VaultFileEntry;


// Initialize the file system / vault file
// Create the file if it does not exist
void init_file();
// Open the vault file 
// on error, print message and return
// on success, return file pointer
FILE* open_vault_file();
// Add an entry to the vault
int save_entry(VaultFileEntry *entry);
int check_master_file_exists();
int check_vault_file_exists();
int read_master_salt(unsigned char *salt);
void init_master_file(const char *master_password);
int verify_master_password(const char *master_password);
int derive_master_key(const char *master_password, unsigned char *key);
int read_all_entries(VaultFileEntry *entries, int max_entries);
int get_entry_count();

#endif
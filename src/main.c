#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/rand.h>

#include "encryption.h"
#include "utils.h"
#include "file_io.h" 
#include "password.h"
#include "messages.h"

int main() {
    char master_password[256];
    unsigned char master_salt[16];
    
    // First time setup - create master password
    if(!check_master_file_exists()){
        printf("%s", get_message(WELCOME_FIRST_TIME));
        
        if (!create_master_password(master_password)) {
            printf("%s", get_message(MASTER_PASSWORD_CREATION_FAILED));
            return 1;
        }
        
        init_master_file(master_password);
        printf("%s", get_message(MASTER_PASSWORD_SET_SUCCESS));
    }
    
    // Prompt for master password
    if (!get_master_password(master_password)) {
        printf("%s", get_message(FAILED_TO_READ_MASTER_PASSWORD));
        return 1;
    }
    
    // Verify master password
    if (!verify_master_password(master_password)) {
        printf("%s", get_message(MASTER_PASSWORD_INCORRECT));
        return 1;
    }
    
    printf("%s", get_message(MASTER_PASSWORD_VERIFIED));
    
    // Initialize vault file if doesn't exist
    if(!check_vault_file_exists()){
        init_file();
    }
    
    // Read master salt for encryption
    if(!read_master_salt(master_salt)){
        printf("%s", get_message(FAILED_READ_SALT));
        return 1;
    }
    
    // Main application loop
    int choice;
    while (1) {
        printf("%s", get_message(MENU_HEADER));
        printf("%s", get_message(MENU_ADD_ENTRY));
        printf("%s", get_message(MENU_LIST_ENTRIES));
        printf("%s", get_message(MENU_VIEW_ENTRY));
        printf("%s", get_message(MENU_EXIT));
        printf("%s", get_message(MENU_CHOICE));
        
        if (scanf("%d", &choice) != 1) {
            printf("%s", get_message(INVALID_INPUT));
            while(getchar() != '\n'); // Clear input buffer
            continue;
        }
        getchar(); // Consume newline
        
        if (choice == 1) {
            PasswordEntry entry;
            
            printf("\n%s", get_message(PROMPT_SERVICE));
            if (fgets(entry.service, MAX_SERVICE_NAME_SIZE, stdin) == NULL) continue;
            entry.service[strcspn(entry.service, "\n")] = '\0';
            
            printf("%s", get_message(PROMPT_IDENTIFIER));
            if (fgets(entry.identifier, MAX_IDENTIFIER_SIZE, stdin) == NULL) continue;
            entry.identifier[strcspn(entry.identifier, "\n")] = '\0';
            
            printf("%s", get_message(PROMPT_PASSWORD));
            if (fgets(entry.password, MAX_PASSWORD_SIZE, stdin) == NULL) continue;
            entry.password[strcspn(entry.password, "\n")] = '\0';
            
            add_entry(entry, master_password, master_salt);
            
        } else if (choice == 2) {
            list_entries_decrypted(master_password, master_salt);
            
        } else if (choice == 3) {
            int entry_num;
            printf("\n%s", get_message(PROMPT_ENTRY_NUMBER));
            if (scanf("%d", &entry_num) == 1) {
                getchar(); // Consume newline
                view_entry(entry_num, master_password, master_salt);
            } else {
                printf("%s", get_message(INVALID_INPUT));
                while(getchar() != '\n'); // Clear input buffer
            }
            
        } else if (choice == 4) {
            printf("%s", get_message(GOODBYE));
            break;
            
        } else {
            printf("%s", get_message(INVALID_CHOICE));
        }
    }

    return 0;
}

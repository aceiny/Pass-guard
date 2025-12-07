#include "messages.h"

//list of messages
static const char* messages[MSGS_COUNT] = {
    [INVALID_MESSAGE] = "Invalid message key\n",
    [MAX_ENTRIES_REACHED] = "Max entries of %u reached\n",
    [NO_ENTRIES_STORED] = "No entries stored\n",
    [ENTRY_ADD_SUCCESS] = "Password entry added successfully\n",
    [ENTRY_ADD_FAILED] = "Failed to add password entry\n",
    [LISTING_ENTRIES] = "\n--- Stored Accounts ---\n",
    [INIT_FILE_FAILED] = "Failed to initialize vault file\n",
    [FILE_OPEN_FAILED] = "Failed to open vault file\n",
    [KEY_DERIVATION_FAILED] = "Key derivation failed\n",
    [ENCRYPTION_FAILED] = "Encryption failed\n",
    [ENTRE_MASTER_PASSWORD] = "Enter master password: ",
    [MASTER_PASSWORD_INCORRECT] = "Master password is incorrect\n",
    [CREATE_MASTER_PASSWORD] = "Create a new master password: ",
    [FAILED_TO_READ_MASTER_PASSWORD] = "Failed to read master password\n",
    [MASTER_PASSWORD_SET_SUCCESS] = "Master password set successfully\n",
    [KEY_DERIVATION_SUCCESS] = "Key derivation success\n",
    [WELCOME_FIRST_TIME] = "=== Welcome to PassGuard ===\nFirst time setup - please create a master password\n\n",
    [MASTER_PASSWORD_CREATION_FAILED] = "Failed to create master password\n",
    [MASTER_PASSWORD_VERIFIED] = "Master password verified!\n\n",
    [FAILED_READ_SALT] = "Failed to read master salt\n",
    [MENU_HEADER] = "\n=== PassGuard Menu ===\n",
    [MENU_ADD_ENTRY] = "1. Add password entry\n",
    [MENU_LIST_ENTRIES] = "2. List all entries\n",
    [MENU_EXIT] = "4. Exit\n",
    [MENU_CHOICE] = "Choice: ",
    [INVALID_INPUT] = "Invalid input\n",
    [INVALID_CHOICE] = "Invalid choice\n",
    [GOODBYE] = "\nGoodbye!\n",
    [PROMPT_SERVICE] = "Service name: ",
    [PROMPT_IDENTIFIER] = "Username/Email: ",
    [PROMPT_PASSWORD] = "Password: ",
    [PASSWORD_TOO_SHORT] = "Master password too short (minimum 4 characters)\n",
    [MENU_VIEW_ENTRY] = "3. View specific entry\n",
    [PROMPT_ENTRY_NUMBER] = "Enter entry number: ",
    [ENTRY_NOT_FOUND] = "Entry not found\n",
    [DECRYPTION_FAILED] = "Decryption failed\n",
    [ENTRY_DETAILS_HEADER] = "\n--- Entry Details ---\n",
    [DISPLAY_SERVICE] = "Service    : %s\n",
    [DISPLAY_IDENTIFIER] = "Identifier : %s\n",
    [DISPLAY_PASSWORD] = "Password   : %s\n",
};

//utility function to get message by key
const char* get_message(MessageKeys key) {
    if (key < 0 || key >= MSGS_COUNT)   {
        return messages[INVALID_MESSAGE];
    }
    return messages[key];
}

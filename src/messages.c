#include "messages.h"

//list of messages
static const char* messages[MSGS_COUNT] = {
    [INVALID_MESSAGE] = "Invalid message key\n",
    [MAX_ENTRIES_REACHED] = "Max entries of %u reached\n",
    [NO_ENTRIES_STORED] = "No entries stored\n",
    [ENTRY_ADDED_SUCCESS] = "Password entry added successfully \n",
    [LISTING_ENTRIES] = "\n--- Stored Accounts ---\n",
};

//utility function to get message by key
const char* get_message(MessageKeys key) {
    if (key < 0 || key >= MSGS_COUNT) {
        return messages[INVALID_MESSAGE];
    }
    return messages[key];
}

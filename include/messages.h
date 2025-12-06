#ifndef MESSAGES_H
#define MESSAGES_H

#define MSGS_COUNT 5
typedef enum {
    INVALID_MESSAGE,
    MAX_ENTRIES_REACHED,
    NO_ENTRIES_STORED,
    ENTRY_ADDED_SUCCESS,
    LISTING_ENTRIES
} MessageKeys;

const char* get_message(MessageKeys key);
#endif
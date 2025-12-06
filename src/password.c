#include "password.h"
#include <stdio.h> 
#include <string.h>
#include "messages.h"

static PasswordEntry vault[MAX_MEMORY_ENTRIES];
static mem_count_t total_entries = 0;

int is_vault_full(){
    if(total_entries >= MAX_MEMORY_ENTRIES){
        return 1;
    }
    return 0;
}

int is_vault_empty(){
    if(total_entries == 0){
        return 1;
    }
    return 0;
}

void add_entry(PasswordEntry password){
    if(is_vault_full()){
        printf(get_message(MAX_ENTRIES_REACHED), (unsigned int)MAX_MEMORY_ENTRIES);
        return;
    }
    vault[total_entries++] = password;
    printf("Password entry added successfully \n");
}

void list_entries(void){
    if(is_vault_empty()){
        printf(get_message(NO_ENTRIES_STORED));
        return; 
    }
    printf(get_message(LISTING_ENTRIES));
    for (mem_count_t i = 0; i < total_entries; i++)
    {
        printf("[%u] Service: %s | Username: %s | Email: %s\n",
               (unsigned int)i,
               vault[i].service,
               vault[i].username,
               vault[i].email);
    }
    
}
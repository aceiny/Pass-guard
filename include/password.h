#ifndef PASSWORD_H
#define PASSWORD_H

//----------------------------------------------
//TYPES 

/*
For this declaration, I use `char` to allocate only 8 bits (-128 ; 127 ).
Using `unsigned` allows the range to extend up to 255,
since these values are always positive (reclaim the sign bit).
*/
typedef unsigned char mem_count_t;  

//----------------------------------------------
//CONSTANTS    

/*
NOTE : Dont extend above 255 
    without adjusting the mem_count_t type above 
*/

static mem_count_t const MAX_SERVICE_NAME_SIZE=128;

static mem_count_t const MAX_PASSWORD_SIZE=128;

static mem_count_t const MAX_EMAIL_SIZE=128;

static mem_count_t const MAX_USERNAME_SIZE=128;

#if 0
We have both email and password user can input them both 
or one of them depending on the service 
#endif

// Max passwords instances to load into memory at once
// NOTE : if u updated this
// to more then 255 adjust also total_entries in password.c 
static mem_count_t const MAX_MEMORY_ENTRIES=150;

//----------------------------------------------
// STRUCTS 
typedef struct {
    char service[MAX_SERVICE_NAME_SIZE];
    char username[MAX_USERNAME_SIZE];
    char email[MAX_EMAIL_SIZE];
    char password[MAX_PASSWORD_SIZE];
} PasswordEntry;

//----------------------------------------------
// Functions prototype
int is_vault_full(VaultOptions *opts);
int is_vault_empty(VaultOptions *opts);
void add_entry(PasswordEntry password);
void list_entries(void);

#endif
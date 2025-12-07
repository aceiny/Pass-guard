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

#define MAX_SERVICE_NAME_SIZE 128

#define MAX_PASSWORD_SIZE 128

#define MAX_EMAIL_SIZE 128

#define MAX_IDENTIFIER_SIZE 128

#if 0
We have both email and password user can input them both 
or one of them depending on the service 
#endif

// Max passwords instances to load into memory at once
// #define MAX_MEMORY_ENTRIES 150

//----------------------------------------------
// STRUCTS 
typedef struct {
    char service[MAX_SERVICE_NAME_SIZE];
    char identifier[MAX_IDENTIFIER_SIZE];
    char password[MAX_PASSWORD_SIZE];
} PasswordEntry;

//----------------------------------------------
// Functions prototype
int is_vault_empty();
void add_entry(PasswordEntry password , char *master_password , unsigned char *master_salt);
void list_entries(void);
void list_entries_decrypted(const char *master_password, unsigned char *master_salt);
void view_entry(int entry_number, const char *master_password, unsigned char *master_salt);

#endif
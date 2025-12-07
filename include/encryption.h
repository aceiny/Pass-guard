#ifndef ENCRYPTION_H  
#define ENCRYPTION_H  

/*
For encryption we will be using AES-256 
AES operates on fixed size blocks — 16 bytes (128 bits) per block.
*/

int derive_key(const char *password, unsigned char *key, unsigned char *salt);

int generate_iv(unsigned char *iv);

int encrypt(unsigned char *plainText, int plainTextLen,
            unsigned char *key, unsigned char *iv,
            unsigned char *cipherText);

int decrypt(unsigned char *cipherText, int cipherTextLen,
            unsigned char *key, unsigned char *iv,
            unsigned char *plainText);
#endif
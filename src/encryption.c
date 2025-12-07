#include "openssl/evp.h"
#include "openssl/rand.h"
#include <string.h>
#include <stdio.h>
#include "encryption.h"
#include "utils.h"

int check_master_password(const char *input_password, const char *stored_hash, const char *stored_salt) {
    unsigned char key[32];
    unsigned char salt[16];
    hex_to_bytes(stored_salt, salt, 16);

    // Derive key from input password using stored salt
    if (!PKCS5_PBKDF2_HMAC(input_password, strlen(input_password), salt, 16, 100000, EVP_sha256(), 32, key)) {
        return 0;
    }

    // Convert derived key to hex for comparison
    char derived_hash_hex[65];
    bytes_to_hex(key, 32, derived_hash_hex);

    // Compare derived hash with stored hash
    if (strncmp(derived_hash_hex, stored_hash, 64) == 0) {
        return 1; // Password matches
    }
    return 0; // Password does not match
}

int ask_for_password(char *password_buffer, size_t buffer_size) {
    printf("Enter master password: ");
    if (fgets(password_buffer, buffer_size, stdin) == NULL) {
        return 0;
    }
    // Remove newline character if present
    size_t len = strlen(password_buffer);
    if (len > 0 && password_buffer[len - 1] == '\n') {
        password_buffer[len - 1] = '\0';
    }
    return 1;
}
int generate_iv(unsigned char *iv) {
    // Generate random IV (16 bytes)
    if (!RAND_bytes(iv, 16)) return 0;
    return 1;
}
int derive_key(const char *password, unsigned char *key, unsigned char *salt) {
    // Generate random salt (16 bytes)
    if (!RAND_bytes(salt, 16)) return 0;

    // Derive 32 byte key using PBKDF2 with SHA-256, 100,000 iterations
    if (!PKCS5_PBKDF2_HMAC(password, strlen(password), salt, 16, 100000, EVP_sha256(), 32, key)) {
        return 0;
    }
    return 1;
}

int encrypt(unsigned char *plainText, int plainTextLen,
            unsigned char *key, unsigned char *iv,
            unsigned char *cipherText) {

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    int len = 0;
    int cipherTextLen = 0;

    // Initialize encryption context
    if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv))
        return -1;

    // Encrypt the plaintext
    if (1 != EVP_EncryptUpdate(ctx, cipherText, &len, plainText, plainTextLen))
        return -1;

    cipherTextLen = len;

    // Finalize encryption
    if (1 != EVP_EncryptFinal_ex(ctx, cipherText + len, &len))
        return -1;

    cipherTextLen += len;

    EVP_CIPHER_CTX_free(ctx);

    return cipherTextLen;
}

int decrypt(unsigned char *cipherText, int cipherTextLen,
            unsigned char *key, unsigned char *iv,
            unsigned char *plainText) {

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    int len = 0;
    int plainTextLen = 0;

    // Initialize decryption context
    if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv)) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    // Decrypt the ciphertext
    if (1 != EVP_DecryptUpdate(ctx, plainText, &len, cipherText, cipherTextLen)) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    plainTextLen = len;

    // Finalize decryption (handles padding)
    if (1 != EVP_DecryptFinal_ex(ctx, plainText + len, &len)) {
        // Bad padding => wrong password, corrupted data, wrong key, wrong IV
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    plainTextLen += len;

    EVP_CIPHER_CTX_free(ctx);

    return plainTextLen;
}

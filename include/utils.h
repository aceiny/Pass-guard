#ifndef UTILS_H
#define UTILS_H
int create_master_password(char* master_password);
int get_master_password(char* master_password);
void print_hex(unsigned char *data, int len);
int hex_to_bytes(const char *hex_str, unsigned char *bytes, int byte_len);
void bytes_to_hex(const unsigned char *bytes, int byte_len, char *hex_str);
#endif
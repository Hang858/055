#ifndef ENDKEM1024_BRIDGE_H
#define ENDKEM1024_BRIDGE_H

#include <stdint.h>

#define END1024_PUBLIC_KEY_SIZE 1027
#define END1024_CIPHERTEXT_SIZE 832
#define END1024_SHARED_KEY_SIZE 32
#define END1024_PRIVATE_KEY_SIZE 8195

int end1024_keypair(uint8_t *pk, uint8_t *sk);
int end1024_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
int end1024_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

#endif

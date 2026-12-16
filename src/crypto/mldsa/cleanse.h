#ifndef MLDSA_CLEANSE_H
#define MLDSA_CLEANSE_H

/* Blazecoin: not part of pq-crystals. Overwrites a buffer in a way the compiler
 * may not leave out. Defined in src/crypto/mldsa44.cpp over the node's own
 * memory_cleanse, so these C files depend on one function and nothing else. */

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

void mldsa_cleanse(void *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif

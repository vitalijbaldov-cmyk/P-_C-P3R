#ifndef PI_KEYRING_H
#define PI_KEYRING_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PI_DEFAULT_KEYRING_SERVICE "pi-cipher-python"
#define PI_DEFAULT_KEYRING_USER    "master-1024b"
#define PI_KEYRING_CHUNK_BYTES     512
#define PI_MASTER_KEY_LEN          1024

/*
 * Low-level platform backend (service, username -> UTF-8 secret string).
 * Return codes for get/set/del: 0 = ok, 1 = not found, -1 = error.
 * For set(): returns 0 on success, -1 on error.
 * out_value is heap-allocated (free() by caller).
 */
int pi_kr_backend_get(const char *service, const char *username,
                      char **out_value, char *err, size_t err_size);
int pi_kr_backend_set(const char *service, const char *username,
                      const char *value, char *err, size_t err_size);
int pi_kr_backend_del(const char *service, const char *username,
                      char *err, size_t err_size);
const char *pi_kr_backend_name(void);

/* High-level sharded master-key storage (compatible with pi_cipher.py). */
int pi_kr_store_master(const char *service, const char *user_base,
                       const uint8_t *master, size_t master_len, int force,
                       char *err, size_t err_size);
int pi_kr_load_master(const char *service, const char *user_base,
                      uint8_t *master_out, size_t master_out_size,
                      char *err, size_t err_size);
int pi_kr_delete_master(const char *service, const char *user_base,
                        char *err, size_t err_size);
int pi_kr_info_master(const char *service, const char *user_base,
                      char *err, size_t err_size);

#ifdef __cplusplus
}
#endif

#endif /* PI_KEYRING_H */

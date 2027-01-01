#include "pi_keyring.h"

#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wincred.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pi_platform.h"

static void set_err(char *err, size_t err_size, const char *fmt, ...) {
    va_list ap;
    if (!err || err_size == 0) return;
    va_start(ap, fmt);
    (void)vsnprintf(err, err_size, fmt, ap);
    va_end(ap);
    err[err_size - 1] = '\0';
}

static void free_secret_wide(wchar_t *w) {
    if (!w) return;
    SecureZeroMemory(w, wcslen(w) * sizeof(wchar_t));
    free(w);
}

static wchar_t *concat_wide(const wchar_t *a, const wchar_t *b, const wchar_t *c) {
    size_t la = a ? wcslen(a) : 0;
    size_t lb = b ? wcslen(b) : 0;
    size_t lc = c ? wcslen(c) : 0;
    wchar_t *out = (wchar_t *)malloc((la + lb + lc + 1) * sizeof(wchar_t));
    size_t pos = 0;
    if (!out) return NULL;
    if (la) { memcpy(out + pos, a, la * sizeof(wchar_t)); pos += la; }
    if (lb) { memcpy(out + pos, b, lb * sizeof(wchar_t)); pos += lb; }
    if (lc) { memcpy(out + pos, c, lc * sizeof(wchar_t)); pos += lc; }
    out[pos] = L'\0';
    return out;
}

/* Decode CredentialBlob like python-keyring DecodingCredential: utf-16 then utf-8. */
static char *decode_cred_blob(const unsigned char *blob, DWORD size) {
    if (size % 2 == 0) {
        size_t off = 0, o = 0, i;
        int ok = 1;
        char *out;
        if (size >= 2 && blob[0] == 0xFF && blob[1] == 0xFE) off = 2; /* UTF-16 BOM */
        out = (char *)malloc((size_t)(size - off) * 2 + 1);
        if (!out) return NULL;
        for (i = off; i < size; i += 2) {
            unsigned int u = (unsigned int)blob[i] | ((unsigned int)blob[i + 1] << 8);
            if (u >= 0xD800u && u <= 0xDBFFu) {
                unsigned int lo;
                if (i + 3 >= size) { ok = 0; break; }
                lo = (unsigned int)blob[i + 2] | ((unsigned int)blob[i + 3] << 8);
                if (lo < 0xDC00u || lo > 0xDFFFu) { ok = 0; break; }
                u = 0x10000u + ((u - 0xD800u) << 10) + (lo - 0xDC00u);
                i += 2;
            } else if (u >= 0xDC00u && u <= 0xDFFFu) {
                ok = 0;
                break;
            }
            if (u == 0) { ok = 0; break; } /* embedded NUL not supported */
            if (u <= 0x7Fu) {
                out[o++] = (char)u;
            } else if (u <= 0x7FFu) {
                out[o++] = (char)(0xC0u | (u >> 6));
                out[o++] = (char)(0x80u | (u & 0x3Fu));
            } else if (u <= 0xFFFFu) {
                out[o++] = (char)(0xE0u | (u >> 12));
                out[o++] = (char)(0x80u | ((u >> 6) & 0x3Fu));
                out[o++] = (char)(0x80u | (u & 0x3Fu));
            } else {
                out[o++] = (char)(0xF0u | (u >> 18));
                out[o++] = (char)(0x80u | ((u >> 12) & 0x3Fu));
                out[o++] = (char)(0x80u | ((u >> 6) & 0x3Fu));
                out[o++] = (char)(0x80u | (u & 0x3Fu));
            }
        }
        if (ok) {
            out[o] = '\0';
            return out;
        }
        free(out);
    }
    /* fallback: UTF-8 */
    if (size == 0) {
        char *empty = (char *)malloc(1);
        if (empty) empty[0] = '\0';
        return empty;
    }
    if (plat_is_valid_utf8(blob, size) && memchr(blob, 0, size) == NULL) {
        char *out = (char *)malloc((size_t)size + 1);
        if (!out) return NULL;
        memcpy(out, blob, size);
        out[size] = '\0';
        return out;
    }
    return NULL;
}

/* Reads a raw credential by exact TargetName. Returns 0 ok, 1 not found, -1 error. */
static int read_raw_credential(const wchar_t *target,
                               wchar_t **out_user_w, char **out_val_u8,
                               char *err, size_t err_size) {
    PCREDENTIALW cred = NULL;
    wchar_t *uw = NULL;
    char *vu = NULL;

    *out_user_w = NULL;
    *out_val_u8 = NULL;

    if (!CredReadW(target, CRED_TYPE_GENERIC, 0, &cred)) {
        DWORD code = GetLastError();
        if (code == ERROR_NOT_FOUND || code == 1168) return 1;
        set_err(err, err_size, "Ошибка CredReadW (код ошибки Windows: %lu)", (unsigned long)code);
        return -1;
    }

    uw = _wcsdup(cred->UserName ? cred->UserName : L"");
    vu = decode_cred_blob(cred->CredentialBlob ? cred->CredentialBlob : (const BYTE *)"", cred->CredentialBlobSize);
    CredFree(cred);

    if (!uw || !vu) {
        free(uw);
        free(vu);
        set_err(err, err_size, "Не удалось декодировать credential blob (ни UTF-16, ни UTF-8) или нехватка памяти");
        return -1;
    }
    *out_user_w = uw;
    *out_val_u8 = vu;
    return 0;
}

static int write_raw_credential(const wchar_t *target, const wchar_t *username,
                                const wchar_t *value, char *err, size_t err_size) {
    CREDENTIALW cred;
    size_t vbytes = wcslen(value) * sizeof(wchar_t);
    BOOL ok;

    memset(&cred, 0, sizeof(cred));
    cred.Type = CRED_TYPE_GENERIC;
    cred.TargetName = (LPWSTR)target;
    cred.UserName = (LPWSTR)username;
    cred.CredentialBlobSize = (DWORD)vbytes;
    cred.CredentialBlob = (LPBYTE)value;
    cred.Comment = (LPWSTR)L"Stored using python-keyring";
    cred.Persist = CRED_PERSIST_ENTERPRISE;
    cred.Flags = 0;

    ok = CredWriteW(&cred, 0);
    if (!ok) {
        DWORD code = GetLastError();
        set_err(err, err_size, "Ошибка CredWriteW (код ошибки Windows: %lu)", (unsigned long)code);
        return -1;
    }
    return 0;
}

static wchar_t *compound_name_w(const wchar_t *user_w, const wchar_t *service_w) {
    return concat_wide(user_w, L"@", service_w);
}

int pi_kr_backend_get(const char *service, const char *username,
                      char **out_value, char *err, size_t err_size) {
    wchar_t *wservice = plat_utf8_to_wide(service);
    wchar_t *wuser = plat_utf8_to_wide(username);
    wchar_t *wcompound = NULL;
    wchar_t *found_user_w = NULL;
    char *found_val = NULL;
    int rc;

    *out_value = NULL;
    if (!wservice || !wuser) {
        free(wservice);
        free(wuser);
        set_err(err, err_size, "Нехватка памяти при конвертации service/username");
        return -1;
    }

    /* Mirror WinVaultKeyring._resolve_credential */
    rc = read_raw_credential(wservice, &found_user_w, &found_val, err, err_size);
    if (rc == -1) {
        free(wservice);
        free(wuser);
        return -1;
    }
    if (rc == 0) {
        int user_match = (username[0] == '\0') || (wcscmp(found_user_w, wuser) == 0);
        if (!user_match) {
            free(found_user_w);
            free(found_val);
            found_user_w = NULL;
            found_val = NULL;
            rc = 1;
        }
    }
    if (rc == 1) {
        wcompound = compound_name_w(wuser, wservice);
        if (!wcompound) {
            free(wservice);
            free(wuser);
            set_err(err, err_size, "Нехватка памяти");
            return -1;
        }
        rc = read_raw_credential(wcompound, &found_user_w, &found_val, err, err_size);
        free(wcompound);
    }

    free(wservice);
    free(wuser);
    free(found_user_w);

    if (rc == 0) {
        *out_value = found_val;
        return 0;
    }
    free(found_val);
    return rc;
}

int pi_kr_backend_set(const char *service, const char *username,
                      const char *value, char *err, size_t err_size) {
    wchar_t *wservice = plat_utf8_to_wide(service);
    wchar_t *wuser = plat_utf8_to_wide(username);
    wchar_t *wvalue = plat_utf8_to_wide(value);
    wchar_t *ex_user_w = NULL;
    char *ex_val_u8 = NULL;
    int rc;
    int ret = -1;

    if (!wservice || !wuser || !wvalue) {
        set_err(err, err_size, "Нехватка памяти при конвертации строк");
        goto done;
    }

    /* WinVaultKeyring.set_password: if target==service exists, move it to existing_user@service */
    rc = read_raw_credential(wservice, &ex_user_w, &ex_val_u8, NULL, 0);
    if (rc == 0) {
        wchar_t *compound_target = compound_name_w(ex_user_w, wservice);
        wchar_t *ex_val_w = plat_utf8_to_wide(ex_val_u8);
        if (!compound_target || !ex_val_w) {
            set_err(err, err_size, "Нехватка памяти");
        } else {
            (void)write_raw_credential(compound_target, ex_user_w, ex_val_w, NULL, 0);
        }
        free(compound_target);
        free_secret_wide(ex_val_w);
    }
    free(ex_user_w);
    free(ex_val_u8);
    ex_user_w = NULL;
    ex_val_u8 = NULL;

    if (write_raw_credential(wservice, wuser, wvalue, err, err_size) != 0) {
        goto done;
    }
    ret = 0;

done:
    free(wservice);
    free(wuser);
    free_secret_wide(wvalue);
    return ret;
}

int pi_kr_backend_del(const char *service, const char *username,
                      char *err, size_t err_size) {
    wchar_t *wservice = plat_utf8_to_wide(service);
    wchar_t *wuser = plat_utf8_to_wide(username);
    wchar_t *wcompound = NULL;
    const wchar_t *targets[2];
    int deleted = 0;
    int i;

    if (!wservice || !wuser) {
        free(wservice);
        free(wuser);
        set_err(err, err_size, "Нехватка памяти");
        return -1;
    }
    wcompound = compound_name_w(wuser, wservice);
    if (!wcompound) {
        free(wservice);
        free(wuser);
        set_err(err, err_size, "Нехватка памяти");
        return -1;
    }

    targets[0] = wservice;
    targets[1] = wcompound;

    for (i = 0; i < 2; i++) {
        wchar_t *ex_user_w = NULL;
        char *ex_val_u8 = NULL;
        int rc = read_raw_credential(targets[i], &ex_user_w, &ex_val_u8, NULL, 0);
        if (rc == 0) {
            if (wcscmp(ex_user_w, wuser) == 0) {
                if (CredDeleteW(targets[i], CRED_TYPE_GENERIC, 0)) {
                    deleted = 1;
                } else {
                    DWORD code = GetLastError();
                    if (code != ERROR_NOT_FOUND && code != 1168) {
                        set_err(err, err_size, "Ошибка CredDeleteW (код %lu)", (unsigned long)code);
                        free(ex_user_w);
                        free(ex_val_u8);
                        free(wservice);
                        free(wuser);
                        free(wcompound);
                        return -1;
                    }
                }
            }
            free(ex_user_w);
            free(ex_val_u8);
        }
    }

    free(wservice);
    free(wuser);
    free(wcompound);
    return deleted ? 0 : 1;
}

const char *pi_kr_backend_name(void) {
    return "WinVault (Windows Credential Manager)";
}

#endif /* _WIN32 */

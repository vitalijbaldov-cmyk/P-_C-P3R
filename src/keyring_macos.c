#include "pi_keyring.h"

#if defined(__APPLE__)

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pi_platform.h"

#define PI_SEC_ERR_ITEM_NOT_FOUND (-25300)

static void set_err(char *err, size_t err_size, const char *fmt, ...) {
    va_list ap;
    if (!err || err_size == 0) return;
    va_start(ap, fmt);
    (void)vsnprintf(err, err_size, fmt, ap);
    va_end(ap);
    err[err_size - 1] = '\0';
}

static CFStringRef cfstr_from_utf8(const char *s) {
    return CFStringCreateWithCString(NULL, s ? s : "", kCFStringEncodingUTF8);
}

static CFDictionaryRef make_query(const char *service, const char *username,
                                  int include_return_data, CFDataRef value_data) {
    CFStringRef keys[6];
    CFTypeRef vals[6];
    CFIndex count = 0;
    CFStringRef s_ref = NULL, u_ref = NULL;
    CFDictionaryRef dict = NULL;

    s_ref = cfstr_from_utf8(service);
    u_ref = cfstr_from_utf8(username);
    if (!s_ref || !u_ref) goto cleanup;

    keys[count] = kSecClass;
    vals[count] = (CFTypeRef)kSecClassGenericPassword;
    count++;

    keys[count] = kSecAttrService;
    vals[count] = (CFTypeRef)s_ref;
    count++;

    keys[count] = kSecAttrAccount;
    vals[count] = (CFTypeRef)u_ref;
    count++;

    if (include_return_data) {
        keys[count] = kSecMatchLimit;
        vals[count] = (CFTypeRef)kSecMatchLimitOne;
        count++;
        keys[count] = kSecReturnData;
        vals[count] = (CFTypeRef)kCFBooleanTrue;
        count++;
    }
    if (value_data) {
        keys[count] = kSecValueData;
        vals[count] = (CFTypeRef)value_data;
        count++;
    }

    dict = CFDictionaryCreate(NULL, (const void **)keys, (const void **)vals, count,
                              &kCFTypeDictionaryKeyCallBacks,
                              &kCFTypeDictionaryValueCallBacks);
cleanup:
    if (s_ref) CFRelease(s_ref);
    if (u_ref) CFRelease(u_ref);
    return dict;
}

static void set_sec_error(char *err, size_t err_size, const char *op, OSStatus status) {
    if (status == -128 || status == -25308) {
        set_err(err, err_size,
                "macOS Keychain: доступ запрещён или требуется разблокировка (status %d при %s). "
                "Выполните: security unlock-keychain",
                (int)status, op);
    } else if (status == -25293) {
        set_err(err, err_size,
                "macOS Keychain: ошибка аутентификации (status %d при %s). "
                "Проверьте разблокировку keychain (security unlock-keychain)",
                (int)status, op);
    } else {
        set_err(err, err_size, "macOS Keychain: ошибка %s (OSStatus %d)", op, (int)status);
    }
}

int pi_kr_backend_get(const char *service, const char *username,
                      char **out_value, char *err, size_t err_size) {
    CFDictionaryRef q = make_query(service, username, 1, NULL);
    CFTypeRef result = NULL;
    OSStatus st;

    *out_value = NULL;
    if (!q) {
        set_err(err, err_size, "macOS Keychain: не удалось создать CFQuery");
        return -1;
    }
    st = SecItemCopyMatching(q, &result);
    CFRelease(q);

    if (st == PI_SEC_ERR_ITEM_NOT_FOUND) return 1;
    if (st != errSecSuccess) {
        set_sec_error(err, err_size, "SecItemCopyMatching", st);
        if (result) CFRelease(result);
        return -1;
    }
    if (!result) {
        set_err(err, err_size, "macOS Keychain: пустой результат SecItemCopyMatching");
        return -1;
    }

    if (CFGetTypeID(result) == CFDataGetTypeID()) {
        CFDataRef d = (CFDataRef)result;
        CFIndex n = CFDataGetLength(d);
        const UInt8 *p = CFDataGetBytePtr(d);
        char *out;
        if (n < 0 || (n > 0 && !p) || (n > 0 && memchr(p, 0, (size_t)n) != NULL)) {
            CFRelease(result);
            set_err(err, err_size, "macOS Keychain: некорректные данные пароля");
            return -1;
        }
        out = (char *)malloc((size_t)n + 1);
        if (!out) {
            CFRelease(result);
            set_err(err, err_size, "Нехватка памяти");
            return -1;
        }
        if (n > 0) memcpy(out, p, (size_t)n);
        out[n] = '\0';
        CFRelease(result);
        *out_value = out;
        return 0;
    }

    if (CFGetTypeID(result) == CFStringGetTypeID()) {
        CFIndex len = CFStringGetLength((CFStringRef)result);
        CFIndex maxbytes = (CFIndex)CFStringGetMaximumSizeForEncoding(len, kCFStringEncodingUTF8) + 1;
        char *out = (char *)malloc((size_t)maxbytes);
        CFIndex used = 0;
        if (!out) {
            CFRelease(result);
            set_err(err, err_size, "Нехватка памяти");
            return -1;
        }
        if (CFStringGetBytes((CFStringRef)result, CFRangeMake(0, len),
                             kCFStringEncodingUTF8, 0, false,
                             (UInt8 *)out, maxbytes, &used) && used >= 0) {
            out[used] = '\0';
            CFRelease(result);
            *out_value = out;
            return 0;
        }
        free(out);
    }

    CFRelease(result);
    set_err(err, err_size, "macOS Keychain: неожиданный тип результата");
    return -1;
}

int pi_kr_backend_set(const char *service, const char *username,
                      const char *value, char *err, size_t err_size) {
    CFDictionaryRef del_q = make_query(service, username, 0, NULL);
    CFDataRef data = NULL;
    CFDictionaryRef add_q = NULL;
    OSStatus st;
    size_t vlen = strlen(value);

    if (!del_q) {
        set_err(err, err_size, "macOS Keychain: не удалось создать CFQuery");
        return -1;
    }
    /* Like keyring.backends.macOS.api.set_generic_password: delete then add */
    st = SecItemDelete(del_q);
    CFRelease(del_q);
    if (st != errSecSuccess && st != PI_SEC_ERR_ITEM_NOT_FOUND) {
        set_sec_error(err, err_size, "SecItemDelete", st);
        return -1;
    }

    data = CFDataCreate(NULL, (const UInt8 *)value, (CFIndex)vlen);
    if (!data) {
        set_err(err, err_size, "macOS Keychain: не удалось создать CFData");
        return -1;
    }
    add_q = make_query(service, username, 0, data);
    CFRelease(data);
    if (!add_q) {
        set_err(err, err_size, "macOS Keychain: не удалось создать CFQuery для записи");
        return -1;
    }

    st = SecItemAdd(add_q, NULL);
    CFRelease(add_q);
    if (st != errSecSuccess) {
        set_sec_error(err, err_size, "SecItemAdd", st);
        return -1;
    }
    return 0;
}

int pi_kr_backend_del(const char *service, const char *username,
                      char *err, size_t err_size) {
    CFDictionaryRef q = make_query(service, username, 0, NULL);
    OSStatus st;
    if (!q) {
        set_err(err, err_size, "macOS Keychain: не удалось создать CFQuery");
        return -1;
    }
    st = SecItemDelete(q);
    CFRelease(q);
    if (st == PI_SEC_ERR_ITEM_NOT_FOUND) return 1;
    if (st != errSecSuccess) {
        set_sec_error(err, err_size, "SecItemDelete", st);
        return -1;
    }
    return 0;
}

const char *pi_kr_backend_name(void) {
    return "macOS Keychain (Security.framework)";
}

#endif /* __APPLE__ */

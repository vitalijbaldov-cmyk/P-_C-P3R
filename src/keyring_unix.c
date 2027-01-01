#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "pi_keyring.h"

#if !defined(_WIN32) && !defined(__APPLE__)

#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <poll.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "pi_platform.h"

#ifdef PI_HAVE_LIBSECRET
#include <libsecret/secret.h>
#endif

#define PI_KR_APPID "Python keyring library"

static void set_err(char *err, size_t err_size, const char *fmt, ...) {
    va_list ap;
    if (!err || err_size == 0) return;
    va_start(ap, fmt);
    (void)vsnprintf(err, err_size, fmt, ap);
    va_end(ap);
    err[err_size - 1] = '\0';
}

static char *make_label(const char *username, const char *service) {
    size_t n = strlen(username) + strlen(service) + 32;
    char *label = (char *)malloc(n);
    if (!label) return NULL;
    (void)snprintf(label, n, "Password for '%s' on '%s'", username, service);
    return label;
}

#ifdef PI_HAVE_LIBSECRET
static int use_secret_tool(void) {
    const char *mode = getenv("PI_CIPHER_KEYRING");
    if (mode && strcmp(mode, "secret-tool") == 0) return 1;
    return 0;
}
#endif

/* ---------------------- secret-tool subprocess fallback ---------------------- */

static int write_all_fd(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n > 0) {
            off += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return -1;
        }
    }
    return 0;
}

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    size_t limit;
    int oom;
} drain_buf;

static void drain_init(drain_buf *b, size_t limit) {
    b->cap = 1024;
    if (b->cap > limit) b->cap = limit;
    b->limit = limit;
    b->len = 0;
    b->oom = 0;
    b->data = (char *)malloc(b->cap + 1);
    if (!b->data) b->oom = 1;
}

static int drain_read(drain_buf *b, int fd) {
    char tmp[4096];
    ssize_t n = read(fd, tmp, sizeof(tmp));
    if (n > 0) {
        size_t keep = (size_t)n;
        if (b->len + keep > b->limit) {
            keep = (b->len < b->limit) ? (b->limit - b->len) : 0;
        }
        if (keep > 0 && !b->oom) {
            if (b->len + keep + 1 > b->cap) {
                size_t ncap = b->cap;
                char *nb;
                while (ncap < b->len + keep + 1) ncap *= 2;
                if (ncap > b->limit + 1) ncap = b->limit + 1;
                nb = (char *)realloc(b->data, ncap);
                if (!nb) b->oom = 1;
                else { b->data = nb; b->cap = ncap; }
            }
            if (!b->oom) memcpy(b->data + b->len, tmp, keep);
        }
        if (!b->oom) {
            b->len += keep;
            b->data[b->len] = '\0';
        }
        return 1;
    }
    if (n == 0) return 0;
    if (errno == EINTR) return 1;
    return 0;
}

static int run_secret_tool(char *const argv[], const char *stdin_data, size_t stdin_len,
                           char **out_stdout, size_t *out_stdout_len,
                           char **out_stderr, size_t *out_stderr_len) {
    int p_in[2] = {-1, -1}, p_out[2] = {-1, -1}, p_err[2] = {-1, -1};
    pid_t pid;
    int status = 0;
    struct sigaction sa_ign, sa_old;
    drain_buf bout, berr;
    int out_open = 1, err_open = 1;
    int wr_ok;

    *out_stdout = NULL;
    *out_stdout_len = 0;
    *out_stderr = NULL;
    *out_stderr_len = 0;
    drain_init(&bout, 16u * 1024u * 1024u);
    drain_init(&berr, 256u * 1024u);

    if (pipe(p_in) != 0) goto sys_err;
    if (pipe(p_out) != 0) goto sys_err;
    if (pipe(p_err) != 0) goto sys_err;

    pid = fork();
    if (pid < 0) goto sys_err;
    if (pid == 0) {
        /* Child */
        if (dup2(p_in[0], 0) < 0) _exit(126);
        if (dup2(p_out[1], 1) < 0) _exit(126);
        if (dup2(p_err[1], 2) < 0) _exit(126);
        close(p_in[0]); close(p_in[1]);
        close(p_out[0]); close(p_out[1]);
        close(p_err[0]); close(p_err[1]);
        execvp("secret-tool", argv);
        _exit(127);
    }

    close(p_in[0]); p_in[0] = -1;
    close(p_out[1]); p_out[1] = -1;
    close(p_err[1]); p_err[1] = -1;

    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.sa_handler = SIG_IGN;
    sigemptyset(&sa_ign.sa_mask);
    (void)sigaction(SIGPIPE, &sa_ign, &sa_old);

    wr_ok = 0;
    if (stdin_data && stdin_len > 0) wr_ok = write_all_fd(p_in[1], stdin_data, stdin_len);
    (void)close(p_in[1]);
    p_in[1] = -1;

    (void)sigaction(SIGPIPE, &sa_old, NULL);

    while (out_open || err_open) {
        struct pollfd fds[2];
        int idx_out = -1, idx_err = -1;
        nfds_t nfds = 0;
        int pr;
        if (out_open) { fds[nfds].fd = p_out[0]; fds[nfds].events = POLLIN; fds[nfds].revents = 0; idx_out = (int)nfds++; }
        if (err_open) { fds[nfds].fd = p_err[0]; fds[nfds].events = POLLIN; fds[nfds].revents = 0; idx_err = (int)nfds++; }
        pr = poll(fds, nfds, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (idx_out >= 0 && fds[idx_out].revents != 0) {
            if (!drain_read(&bout, p_out[0])) {
                close(p_out[0]); p_out[0] = -1;
                out_open = 0;
            }
        }
        if (idx_err >= 0 && fds[idx_err].revents != 0) {
            if (!drain_read(&berr, p_err[0])) {
                close(p_err[0]); p_err[0] = -1;
                err_open = 0;
            }
        }
    }

    if (p_out[0] >= 0) { close(p_out[0]); p_out[0] = -1; }
    if (p_err[0] >= 0) { close(p_err[0]); p_err[0] = -1; }

    while (waitpid(pid, &status, 0) < 0) {
        if (errno == EINTR) continue;
        goto sys_err;
    }

    if (bout.oom || berr.oom || !bout.data || !berr.data) {
        free(bout.data); free(berr.data);
        return -999;
    }

    {
        char *s_out = bout.data;
        char *s_err = berr.data;
        size_t l_out = bout.len;
        size_t l_err = berr.len;
        if (wr_ok != 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0) {
            free(s_out); free(s_err);
            return -1;
        }
        *out_stdout = s_out;
        *out_stdout_len = l_out;
        *out_stderr = s_err;
        *out_stderr_len = l_err;
        if (!WIFEXITED(status)) return 128;
        return WEXITSTATUS(status);
    }

sys_err:
    free(bout.data);
    free(berr.data);
    if (p_in[0] >= 0) close(p_in[0]);
    if (p_in[1] >= 0) close(p_in[1]);
    if (p_out[0] >= 0) close(p_out[0]);
    if (p_out[1] >= 0) close(p_out[1]);
    if (p_err[0] >= 0) close(p_err[0]);
    if (p_err[1] >= 0) close(p_err[1]);
    return -999;
}

static void trim_err_newline(char *s) {
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r')) s[--n] = '\0';
}

static int tool_get(const char *service, const char *username,
                    char **out_value, char *err, size_t err_size) {
    char *argv[7];
    char *sout = NULL, *serr = NULL;
    size_t lout = 0, lerr = 0;
    int code;

    argv[0] = (char *)"secret-tool";
    argv[1] = (char *)"lookup";
    argv[2] = (char *)"service";
    argv[3] = (char *)service;
    argv[4] = (char *)"username";
    argv[5] = (char *)username;
    argv[6] = NULL;

    code = run_secret_tool(argv, NULL, 0, &sout, &lout, &serr, &lerr);
    if (code == -999) {
        set_err(err, err_size, "Не удалось запустить secret-tool (pipe/fork)");
        free(sout); free(serr);
        return -1;
    }
    if (code == 0) {
        /* Non-tty output has no trailing newline; strip defensively if present */
        if (lout > 0 && sout[lout - 1] == '\n') sout[--lout] = '\0';
        if (memchr(sout, 0, lout) != NULL) {
            set_err(err, err_size, "secret-tool lookup вернул данные с NUL-байтом");
            free(sout); free(serr);
            return -1;
        }
        free(serr);
        *out_value = sout;
        return 0;
    }
    if (code == 1 && lerr == 0) {
        free(sout); free(serr);
        return 1; /* not found */
    }
    if (code == 127) {
        set_err(err, err_size,
                "Утилита secret-tool не найдена. Установите пакет libsecret-tools "
                "или используйте --key-file / --key / PI_CIPHER_KEY.");
    } else {
        trim_err_newline(serr);
        if (lerr > 0) {
            set_err(err, err_size, "Ошибка secret-tool lookup: %s "
                    "(если Secret Service не запущен, используйте --key-file/--key/PI_CIPHER_KEY)", serr);
        } else {
            set_err(err, err_size, "Ошибка secret-tool lookup (код %d, возможно Secret Service недоступен). "
                    "Используйте --key-file / --key / PI_CIPHER_KEY.", code);
        }
    }
    free(sout);
    free(serr);
    return -1;
}

static int tool_set(const char *service, const char *username,
                    const char *value, char *err, size_t err_size) {
    char *label = make_label(username, service);
    char *lbl_arg = NULL;
    char *argv[13];
    char *sout = NULL, *serr = NULL;
    size_t lout = 0, lerr = 0;
    int code;

    if (!label) {
        set_err(err, err_size, "Нехватка памяти");
        return -1;
    }
    lbl_arg = (char *)malloc(strlen(label) + 9);
    if (!lbl_arg) {
        free(label);
        set_err(err, err_size, "Нехватка памяти");
        return -1;
    }
    strcpy(lbl_arg, "--label=");
    strcat(lbl_arg, label);

    argv[0] = (char *)"secret-tool";
    argv[1] = (char *)"store";
    argv[2] = lbl_arg;
    argv[3] = (char *)"service";
    argv[4] = (char *)service;
    argv[5] = (char *)"username";
    argv[6] = (char *)username;
    argv[7] = (char *)"application";
    argv[8] = (char *)PI_KR_APPID;
    argv[9] = NULL;

    code = run_secret_tool(argv, value, strlen(value), &sout, &lout, &serr, &lerr);
    free(label);
    free(lbl_arg);

    if (code == 0) {
        free(sout); free(serr);
        return 0;
    }
    if (code == -999) {
        set_err(err, err_size, "Не удалось запустить secret-tool (pipe/fork)");
    } else if (code == 127) {
        set_err(err, err_size, "Утилита secret-tool не найдена (установите libsecret-tools).");
    } else {
        trim_err_newline(serr);
        set_err(err, err_size, "Ошибка secret-tool store (код %d): %s "
                "(если Secret Service не запущен, используйте --key-file/--key/PI_CIPHER_KEY)", code, serr);
    }
    free(sout); free(serr);
    return -1;
}

static int tool_del(const char *service, const char *username,
                    char *err, size_t err_size) {
    char *argv[7];
    char *sout = NULL, *serr = NULL;
    size_t lout = 0, lerr = 0;
    int code;

    argv[0] = (char *)"secret-tool";
    argv[1] = (char *)"clear";
    argv[2] = (char *)"service";
    argv[3] = (char *)service;
    argv[4] = (char *)"username";
    argv[5] = (char *)username;
    argv[6] = NULL;

    code = run_secret_tool(argv, NULL, 0, &sout, &lout, &serr, &lerr);
    free(sout);
    if (code == 0) { free(serr); return 0; }
    if (code == 1 && lerr == 0) { free(serr); return 1; }
    if (code == 127) set_err(err, err_size, "Утилита secret-tool не найдена.");
    else {
        trim_err_newline(serr);
        set_err(err, err_size, "Ошибка secret-tool clear (код %d): %s", code, serr);
    }
    free(serr);
    return -1;
}

/* ---------------------- dispatch ---------------------- */

#ifdef PI_HAVE_LIBSECRET
static int libsecret_get(const char *service, const char *username,
                         char **out_value, char *err, size_t err_size) {
    GHashTable *attrs = g_hash_table_new(g_str_hash, g_str_equal);
    GError *gerr = NULL;
    gchar *pw;
    char *copy;

    *out_value = NULL;
    if (!attrs) {
        set_err(err, err_size, "Нехватка памяти (GHashTable)");
        return -1;
    }
    g_hash_table_insert(attrs, (gpointer)"service", (gpointer)service);
    g_hash_table_insert(attrs, (gpointer)"username", (gpointer)username);

    pw = secret_password_lookupv_sync(NULL, attrs, NULL, &gerr);
    g_hash_table_unref(attrs);

    if (gerr != NULL) {
        set_err(err, err_size, "Secret Service (libsecret): %s. "
                "Если keyring не запущен, используйте --key-file/--key/PI_CIPHER_KEY.", gerr->message);
        g_error_free(gerr);
        if (pw) secret_password_free(pw);
        return -1;
    }
    if (pw == NULL) return 1;

    copy = strdup(pw);
    secret_password_free(pw);
    if (!copy) {
        set_err(err, err_size, "Нехватка памяти");
        return -1;
    }
    *out_value = copy;
    return 0;
}

static int libsecret_set(const char *service, const char *username,
                         const char *value, char *err, size_t err_size) {
    GHashTable *attrs = g_hash_table_new(g_str_hash, g_str_equal);
    GError *gerr = NULL;
    char *label;
    gboolean ok;

    if (!attrs || !(label = make_label(username, service))) {
        if (attrs) g_hash_table_unref(attrs);
        set_err(err, err_size, "Нехватка памяти");
        return -1;
    }
    g_hash_table_insert(attrs, (gpointer)"service", (gpointer)service);
    g_hash_table_insert(attrs, (gpointer)"username", (gpointer)username);
    g_hash_table_insert(attrs, (gpointer)"application", (gpointer)PI_KR_APPID);

    ok = secret_password_storev_sync(NULL, attrs, NULL, label, value, NULL, &gerr);
    g_hash_table_unref(attrs);
    free(label);

    if (!ok || gerr != NULL) {
        set_err(err, err_size, "Secret Service (libsecret) store: %s. "
                "Если keyring не запущен, используйте --key-file/--key/PI_CIPHER_KEY.",
                gerr ? gerr->message : "неизвестная ошибка");
        if (gerr) g_error_free(gerr);
        return -1;
    }
    return 0;
}

static int libsecret_del(const char *service, const char *username,
                         char *err, size_t err_size) {
    GHashTable *attrs = g_hash_table_new(g_str_hash, g_str_equal);
    GError *gerr = NULL;
    gboolean ok;

    if (!attrs) {
        set_err(err, err_size, "Нехватка памяти");
        return -1;
    }
    g_hash_table_insert(attrs, (gpointer)"service", (gpointer)service);
    g_hash_table_insert(attrs, (gpointer)"username", (gpointer)username);

    ok = secret_password_clearv_sync(NULL, attrs, NULL, &gerr);
    g_hash_table_unref(attrs);

    if (gerr != NULL) {
        set_err(err, err_size, "Secret Service (libsecret) clear: %s", gerr->message);
        g_error_free(gerr);
        return -1;
    }
    return ok ? 0 : 1;
}
#endif /* PI_HAVE_LIBSECRET */

int pi_kr_backend_get(const char *service, const char *username,
                      char **out_value, char *err, size_t err_size) {
#ifdef PI_HAVE_LIBSECRET
    if (!use_secret_tool())
        return libsecret_get(service, username, out_value, err, err_size);
#endif
    return tool_get(service, username, out_value, err, err_size);
}

int pi_kr_backend_set(const char *service, const char *username,
                      const char *value, char *err, size_t err_size) {
#ifdef PI_HAVE_LIBSECRET
    if (!use_secret_tool())
        return libsecret_set(service, username, value, err, err_size);
#endif
    return tool_set(service, username, value, err, err_size);
}

int pi_kr_backend_del(const char *service, const char *username,
                      char *err, size_t err_size) {
#ifdef PI_HAVE_LIBSECRET
    if (!use_secret_tool())
        return libsecret_del(service, username, err, err_size);
#endif
    return tool_del(service, username, err, err_size);
}

const char *pi_kr_backend_name(void) {
#ifdef PI_HAVE_LIBSECRET
    if (!use_secret_tool()) return "Secret Service (libsecret)";
#endif
    return "Secret Service (secret-tool)";
}

#endif /* !defined(_WIN32) && !defined(__APPLE__) */

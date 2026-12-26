#ifndef UGARIT_DBMS_LIBUGARIT_H
#define UGARIT_DBMS_LIBUGARIT_H

/*
 * Public C17-compatible Client SDK ABI for UgaritDB.
 * Must compile cleanly with -std=c17 -Wall -Wextra -Wpedantic -Werror
 * and preprocess cleanly for Python cffi (-DUGARIT_CFFI_CDEF).
 */

#ifndef UGARIT_CFFI_CDEF
#include <stddef.h>
#include <stdint.h>
#endif

#include "ugarit/framework/ugarit_abi.h"

#if defined(__cplusplus) && !defined(UGARIT_CFFI_CDEF)
extern "C" {
#endif

#define UGARIT_CLIENT_ABI_VERSION_MAJOR 1U
#define UGARIT_CLIENT_ABI_VERSION_MINOR 2U
#define UGARIT_CLIENT_ABI_VERSION_PATCH 0U

/* The detail of ugarit_client_last_error for a statement that was cancelled. */
#define UGARIT_DETAIL_CANCELLED 100U
/* Details of UGARIT_ERR_WRITE_BUSY: the lock was not free within lock_timeout,
 * and two transactions waited for each other. */
#define UGARIT_DETAIL_LOCK_TIMEOUT 9U
#define UGARIT_DETAIL_DEADLOCK 10U

typedef struct ugarit_client ugarit_client_t;
typedef struct ugarit_result ugarit_result_t;

typedef enum ugarit_column_type {
    UGARIT_COL_INT64 = 1,
    UGARIT_COL_DOUBLE = 2,
    UGARIT_COL_TEXT = 3,
    UGARIT_COL_BLOB = 4,
    UGARIT_COL_BOOL = 5
} ugarit_column_type_t;

typedef enum ugarit_value_type {
    UGARIT_VAL_NULL = 0,
    UGARIT_VAL_BOOL = 1,
    UGARIT_VAL_INT64 = 2,
    UGARIT_VAL_DOUBLE = 3,
    UGARIT_VAL_TEXT = 4
} ugarit_value_type_t;

typedef struct ugarit_connect_options {
    const char *host;
    uint16_t port;
    const char *ca_file;
    const char *client_cert_file;
    const char *client_key_file;
    const char *username;
    const char *password;
    const char *alpn_protocol;
    uint32_t io_timeout_ms;
    uint32_t max_frame_payload_bytes;
    uint32_t scram_max_iterations;
} ugarit_connect_options_t;

UGARIT_API uint32_t ugarit_client_abi_version(void);

UGARIT_API ugarit_status_t ugarit_client_connect(
    const ugarit_connect_options_t *opts,
    ugarit_client_t **out_client);

UGARIT_API ugarit_status_t ugarit_client_execute(
    ugarit_client_t *client,
    const char *sql,
    size_t sql_len,
    ugarit_result_t **out_result);

/*
 * Stop the statement that another thread runs with ugarit_client_execute on this
 * client. That call then returns UGARIT_ERR_LIMIT_EXCEEDED with the detail
 * UGARIT_DETAIL_CANCELLED, or its result if the statement ended first. Without a
 * running statement nothing happens. This is the only function that may run at the
 * same time as another one on the same client, but never at the same time as
 * ugarit_client_close. The connection stays open. Since client ABI 1.2.
 */
UGARIT_API ugarit_status_t ugarit_client_cancel(ugarit_client_t *client);

/*
 * Create a user, or give a user a new password of 12 to 1024 bytes. The
 * connected user must be an administrator. The password stays in this process:
 * the server receives a SCRAM-SHA-256 verifier. Since client ABI 1.1.
 */
UGARIT_API ugarit_status_t ugarit_client_create_user(
    ugarit_client_t *client,
    const char *username,
    const char *password,
    int is_admin);
UGARIT_API ugarit_status_t ugarit_client_change_password(
    ugarit_client_t *client,
    const char *username,
    const char *new_password);

UGARIT_API ugarit_status_t ugarit_client_last_error(
    const ugarit_client_t *client,
    uint32_t *out_detail,
    char *buf,
    size_t buf_len);

UGARIT_API void ugarit_client_close(ugarit_client_t *client);

UGARIT_API uint64_t ugarit_result_affected_rows(const ugarit_result_t *res);
UGARIT_API size_t ugarit_result_column_count(const ugarit_result_t *res);
UGARIT_API const char *ugarit_result_column_name(const ugarit_result_t *res, size_t col_idx);
UGARIT_API uint8_t ugarit_result_column_type(const ugarit_result_t *res, size_t col_idx);
UGARIT_API size_t ugarit_result_row_count(const ugarit_result_t *res);
UGARIT_API uint8_t ugarit_result_value_type(const ugarit_result_t *res, size_t row_idx, size_t col_idx);

UGARIT_API ugarit_status_t ugarit_result_get_int64(
    const ugarit_result_t *res, size_t row_idx, size_t col_idx, int64_t *out_val);
UGARIT_API ugarit_status_t ugarit_result_get_double(
    const ugarit_result_t *res, size_t row_idx, size_t col_idx, double *out_val);
UGARIT_API ugarit_status_t ugarit_result_get_bool(
    const ugarit_result_t *res, size_t row_idx, size_t col_idx, int *out_val);
UGARIT_API ugarit_status_t ugarit_result_get_text(
    const ugarit_result_t *res, size_t row_idx, size_t col_idx, const char **out_data, size_t *out_len);

UGARIT_API void ugarit_result_free(ugarit_result_t *res);

#if defined(__cplusplus) && !defined(UGARIT_CFFI_CDEF)
}
#endif

#endif /* UGARIT_DBMS_LIBUGARIT_H */

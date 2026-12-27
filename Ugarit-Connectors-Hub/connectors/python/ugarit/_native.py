"""libugarit.h, loaded with cffi."""
import ctypes.util
import os
import sys
from pathlib import Path

import cffi

ABI = (1, 3)

ffi = cffi.FFI()
ffi.cdef("""
typedef int32_t ugarit_status_t;
typedef enum ugarit_target {
    UGARIT_TARGET_ANY = 0, UGARIT_TARGET_MAIN = 1, UGARIT_TARGET_STANDBY = 2, UGARIT_TARGET_PREFER_STANDBY = 3
} ugarit_target_t;
typedef struct ugarit_client ugarit_client_t;
typedef struct ugarit_result ugarit_result_t;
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
uint32_t ugarit_client_abi_version(void);
ugarit_status_t ugarit_client_connect(const ugarit_connect_options_t *opts, ugarit_client_t **out_client);
ugarit_status_t ugarit_client_connect_target(const ugarit_connect_options_t *opts, ugarit_target_t target, ugarit_client_t **out_client);
ugarit_status_t ugarit_client_server(const ugarit_client_t *client, const char **out_host, uint16_t *out_port);
int ugarit_client_is_open(const ugarit_client_t *client);
ugarit_status_t ugarit_client_execute(ugarit_client_t *client, const char *sql, size_t sql_len, ugarit_result_t **out_result);
ugarit_status_t ugarit_client_cancel(ugarit_client_t *client);
ugarit_status_t ugarit_client_create_user(ugarit_client_t *client, const char *username, const char *password, int is_admin);
ugarit_status_t ugarit_client_change_password(ugarit_client_t *client, const char *username, const char *new_password);
ugarit_status_t ugarit_client_last_error(const ugarit_client_t *client, uint32_t *out_detail, char *buf, size_t buf_len);
void ugarit_client_close(ugarit_client_t *client);
uint64_t ugarit_result_affected_rows(const ugarit_result_t *res);
size_t ugarit_result_column_count(const ugarit_result_t *res);
const char *ugarit_result_column_name(const ugarit_result_t *res, size_t col_idx);
uint8_t ugarit_result_column_type(const ugarit_result_t *res, size_t col_idx);
size_t ugarit_result_row_count(const ugarit_result_t *res);
uint8_t ugarit_result_value_type(const ugarit_result_t *res, size_t row_idx, size_t col_idx);
ugarit_status_t ugarit_result_get_int64(const ugarit_result_t *res, size_t row_idx, size_t col_idx, int64_t *out_val);
ugarit_status_t ugarit_result_get_double(const ugarit_result_t *res, size_t row_idx, size_t col_idx, double *out_val);
ugarit_status_t ugarit_result_get_bool(const ugarit_result_t *res, size_t row_idx, size_t col_idx, int *out_val);
ugarit_status_t ugarit_result_get_text(const ugarit_result_t *res, size_t row_idx, size_t col_idx, const char **out_data, size_t *out_len);
void ugarit_result_free(ugarit_result_t *res);
""")


def _open():
    name = {"win32": "ugarit_client.dll", "darwin": "libugarit_client.dylib"}.get(sys.platform, "libugarit_client.so")
    chosen = os.environ.get("UGARIT_CLIENT_LIBRARY")
    bundled = Path(__file__).with_name(name)
    path = Path(chosen).resolve() if chosen else bundled if bundled.is_file() else None
    if path is None:
        path = ctypes.util.find_library("ugarit_client")
        if path is None:
            raise ImportError(f"{name} was not found. Set UGARIT_CLIENT_LIBRARY to its path.")
    elif sys.platform == "win32":
        os.add_dll_directory(str(path.parent))
    library = ffi.dlopen(str(path))
    version = library.ugarit_client_abi_version()
    if version >> 16 != ABI[0] or (version >> 8) & 0xFF < ABI[1]:
        raise ImportError(f"{path} has client ABI {version >> 16}.{(version >> 8) & 0xFF}, but {ABI[0]}.{ABI[1]} is needed")
    return library


lib = _open()
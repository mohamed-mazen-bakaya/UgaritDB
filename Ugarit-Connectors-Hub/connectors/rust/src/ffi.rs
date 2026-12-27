//! The parts of libugarit.h that this crate uses.
use std::os::raw::{c_char, c_int};

#[repr(C)]
pub struct Client {
    _private: [u8; 0],
}

#[repr(C)]
pub struct Result {
    _private: [u8; 0],
}

#[repr(C)]
pub struct ConnectOptions {
    pub host: *const c_char,
    pub port: u16,
    pub ca_file: *const c_char,
    pub client_cert_file: *const c_char,
    pub client_key_file: *const c_char,
    pub username: *const c_char,
    pub password: *const c_char,
    pub alpn_protocol: *const c_char,
    pub io_timeout_ms: u32,
    pub max_frame_payload_bytes: u32,
    pub scram_max_iterations: u32,
}

extern "C" {
    pub fn ugarit_client_abi_version() -> u32;
    pub fn ugarit_client_connect(options: *const ConnectOptions, client: *mut *mut Client) -> i32;
    pub fn ugarit_client_connect_target(options: *const ConnectOptions, target: i32, client: *mut *mut Client) -> i32;
    pub fn ugarit_client_server(client: *const Client, host: *mut *const c_char, port: *mut u16) -> i32;
    pub fn ugarit_client_is_open(client: *const Client) -> c_int;
    pub fn ugarit_client_execute(client: *mut Client, sql: *const c_char, length: usize, result: *mut *mut Result) -> i32;
    pub fn ugarit_client_cancel(client: *mut Client) -> i32;
    pub fn ugarit_client_last_error(client: *const Client, detail: *mut u32, text: *mut c_char, size: usize) -> i32;
    pub fn ugarit_client_close(client: *mut Client);
    pub fn ugarit_result_affected_rows(result: *const Result) -> u64;
    pub fn ugarit_result_column_count(result: *const Result) -> usize;
    pub fn ugarit_result_column_name(result: *const Result, column: usize) -> *const c_char;
    pub fn ugarit_result_column_type(result: *const Result, column: usize) -> u8;
    pub fn ugarit_result_row_count(result: *const Result) -> usize;
    pub fn ugarit_result_value_type(result: *const Result, row: usize, column: usize) -> u8;
    pub fn ugarit_result_get_int64(result: *const Result, row: usize, column: usize, out: *mut i64) -> i32;
    pub fn ugarit_result_get_double(result: *const Result, row: usize, column: usize, out: *mut f64) -> i32;
    pub fn ugarit_result_get_bool(result: *const Result, row: usize, column: usize, out: *mut c_int) -> i32;
    pub fn ugarit_result_get_text(result: *const Result, row: usize, column: usize, data: *mut *const c_char, size: *mut usize) -> i32;
    pub fn ugarit_result_free(result: *mut Result);
}

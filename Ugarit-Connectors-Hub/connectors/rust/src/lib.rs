//! UgaritDB client over the library `ugarit_client`.
//!
//! ```no_run
//! # fn main() -> Result<(), ugarit::Error> {
//! let mut db = ugarit::Config::new("127.0.0.1", "operator", "password", "server.crt").connect()?;
//! db.execute("INSERT INTO t VALUES (?, ?)", &[1.into(), "one".into()])?;
//! for row in db.query("SELECT id, name FROM t", &[])?.rows {
//!     println!("{:?} {:?}", row[0].as_i64(), row[1].as_str());
//! }
//! # Ok(())
//! # }
//! ```
#![warn(unsafe_op_in_unsafe_fn)]

mod ffi;
mod value;

use std::ffi::{CStr, CString};
use std::fmt;
use std::ops::{Deref, DerefMut};
use std::ptr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

pub use value::Value;

/// `status` is a status code of libugarit.h, or 0 for errors of this crate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    pub status: i32,
    pub detail: u32,
    pub message: String,
}

impl Error {
    pub const NOT_FOUND: i32 = 2;
    pub const PERMISSION_DENIED: i32 = 6;
    /// Another transaction changed the same row. Try again.
    pub const WRITE_BUSY: i32 = 7;
    /// The server is a standby of a cluster, which only reads.
    pub const READ_ONLY: i32 = 14;

    /// The statement was stopped with [`Canceller::cancel`].
    pub fn is_cancelled(&self) -> bool {
        self.detail == 100
    }

    pub(crate) fn driver(message: impl Into<String>) -> Self {
        Self { status: 0, detail: 0, message: message.into() }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{} (status {})", self.message, self.status)
    }
}

impl std::error::Error for Error {}

/// Which server of a cluster a connection wants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// The first that answers, in random order, so that connections spread over all.
    Any = 0,
    /// The server that takes changes.
    Main = 1,
    /// A server that only reads.
    Standby = 2,
    /// A server that only reads, else the main server.
    PreferStandby = 3,
}

/// The settings of a connection.
#[derive(Clone)]
pub struct Config {
    /// One server, or the servers of a cluster: "db1,db2:5434".
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    /// The certificate (PEM) that the server is checked against.
    pub ca_file: String,
    pub cert_file: Option<String>,
    pub key_file: Option<String>,
    pub timeout: Duration,
    /// Without one, [`Target::Main`] for several servers and [`Target::Any`] for one.
    pub target: Option<Target>,
}

impl Config {
    pub fn new(host: &str, user: &str, password: &str, ca_file: &str) -> Self {
        Self {
            host: host.into(),
            port: 5433,
            user: user.into(),
            password: password.into(),
            ca_file: ca_file.into(),
            cert_file: None,
            key_file: None,
            timeout: Duration::from_secs(30),
            target: None,
        }
    }

    pub fn connect(&self) -> Result<Connection, Error> {
        // SAFETY: the function has no arguments and no state.
        let version = unsafe { ffi::ugarit_client_abi_version() };
        if version >> 16 != 1 || (version >> 8) & 0xff < 3 {
            return Err(Error::driver(format!("The client library has the ABI {}.{}, but 1.3 is needed", version >> 16, (version >> 8) & 0xff)));
        }
        let text = |value: &str| CString::new(value).map_err(|_| Error::driver("A setting contains a zero byte"));
        let optional = |value: &Option<String>| value.as_deref().map(text).transpose();
        let (host, ca, user, password) = (text(&self.host)?, text(&self.ca_file)?, text(&self.user)?, text(&self.password)?);
        let (cert, key) = (optional(&self.cert_file)?, optional(&self.key_file)?);
        let pointer = |value: &Option<CString>| value.as_ref().map_or(ptr::null(), |text| text.as_ptr());
        let options = ffi::ConnectOptions {
            host: host.as_ptr(),
            port: self.port,
            ca_file: ca.as_ptr(),
            client_cert_file: pointer(&cert),
            client_key_file: pointer(&key),
            username: user.as_ptr(),
            password: password.as_ptr(),
            alpn_protocol: ptr::null(),
            io_timeout_ms: self.timeout.as_millis().clamp(1, i32::MAX as u128) as u32,
            max_frame_payload_bytes: 0,
            scram_max_iterations: 0,
        };
        let mut client = ptr::null_mut();
        // SAFETY: all texts of options live until the end of this function.
        let status = unsafe {
            match self.target {
                None => ffi::ugarit_client_connect(&options, &mut client),
                Some(target) => ffi::ugarit_client_connect_target(&options, target as i32, &mut client),
            }
        };
        match status {
            0 => Ok(Connection { client, open: Canceller(Arc::new(Mutex::new(Some(Client(client))))) }),
            Error::PERMISSION_DENIED => {
                Err(Error { status: Error::PERMISSION_DENIED, detail: 0, message: "The server refused the user name or the password".into() })
            }
            status => Err(Error { status, detail: 0, message: format!("Could not connect to {}:{}", self.host, self.port) }),
        }
    }
}

// Without the password
impl fmt::Debug for Config {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("Config").field("host", &self.host).field("port", &self.port).field("user", &self.user).finish_non_exhaustive()
    }
}

/// The columns and rows of a query.
#[derive(Clone, Debug, PartialEq)]
pub struct Rows {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
}

struct Handle(*mut ffi::Result);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle came from ugarit_client_execute and is freed once.
        unsafe { ffi::ugarit_result_free(self.0) }
    }
}

struct Client(*mut ffi::Client);

// SAFETY: the pointer is only used to cancel, which the library allows from any thread.
unsafe impl Send for Client {}

/// Stops the running statement of a connection from another thread.
#[derive(Clone)]
pub struct Canceller(Arc<Mutex<Option<Client>>>);

impl Canceller {
    /// The statement then fails, see [`Error::is_cancelled`], unless it ended before. Nothing happens when no statement runs.
    pub fn cancel(&self) {
        if let Some(client) = &*self.0.lock().unwrap_or_else(PoisonError::into_inner) {
            // SAFETY: the connection takes the client out, under this lock, before it closes it.
            unsafe { ffi::ugarit_client_cancel(client.0) };
        }
    }
}

impl fmt::Debug for Canceller {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("Canceller")
    }
}

/// A connection. Each statement commits by itself, unless a transaction is open.
#[derive(Debug)]
pub struct Connection {
    client: *mut ffi::Client,
    open: Canceller,
}

// SAFETY: the library lets any thread use a client, one at a time. All methods need &mut self.
unsafe impl Send for Connection {}

impl Connection {
    /// False after the server stopped or gave its role to another one. Then connect again.
    pub fn is_open(&self) -> bool {
        // SAFETY: the client is open until self is dropped.
        unsafe { ffi::ugarit_client_is_open(self.client) != 0 }
    }

    /// The host and the port of the server.
    pub fn server(&self) -> (String, u16) {
        let (mut host, mut port) = (ptr::null(), 0);
        // SAFETY: the client is open until self is dropped, and so long lives the text.
        let host = unsafe {
            ffi::ugarit_client_server(self.client, &mut host, &mut port);
            CStr::from_ptr(host)
        };
        (host.to_string_lossy().into_owned(), port)
    }

    fn run(&mut self, sql: &str, parameters: &[Value]) -> Result<Handle, Error> {
        let text = value::bind(sql, parameters)?;
        if text.is_empty() {
            return Err(Error::driver("The statement is empty"));
        }
        let mut result = ptr::null_mut();
        // SAFETY: the client is open until self is dropped, and the text has the given length.
        let status = unsafe { ffi::ugarit_client_execute(self.client, text.as_ptr().cast(), text.len(), &mut result) };
        if status == 0 {
            return Ok(Handle(result));
        }
        let mut detail = 0;
        let mut message = [0u8; 4200];
        // SAFETY: the buffer has the given size, and it stays zero-terminated.
        unsafe { ffi::ugarit_client_last_error(self.client, &mut detail, message.as_mut_ptr().cast(), message.len()) };
        let message = CStr::from_bytes_until_nul(&message).unwrap_or_default().to_string_lossy().into_owned();
        Err(Error { status, detail, message })
    }

    /// For another thread, to stop the statements of this connection.
    pub fn canceller(&self) -> Canceller {
        self.open.clone()
    }

    /// Runs a statement and returns the number of changed rows.
    pub fn execute(&mut self, sql: &str, parameters: &[Value]) -> Result<u64, Error> {
        let result = self.run(sql, parameters)?;
        // SAFETY: the result is valid until it is dropped.
        Ok(unsafe { ffi::ugarit_result_affected_rows(result.0) })
    }

    /// Runs a statement and returns its rows. Each `?` takes the next parameter.
    pub fn query(&mut self, sql: &str, parameters: &[Value]) -> Result<Rows, Error> {
        let result = self.run(sql, parameters)?;
        // SAFETY: the result is valid until it is dropped, and the indexes are below its counts.
        unsafe {
            let count = ffi::ugarit_result_column_count(result.0);
            let columns = (0..count)
                .map(|column| CStr::from_ptr(ffi::ugarit_result_column_name(result.0, column)).to_string_lossy().into_owned())
                .collect();
            let rows = (0..ffi::ugarit_result_row_count(result.0))
                .map(|row| (0..count).map(|column| read(&result, row, column)).collect())
                .collect::<Result<_, _>>()?;
            Ok(Rows { columns, rows })
        }
    }

    /// Starts a transaction with snapshot isolation. It is rolled back unless it is committed.
    pub fn transaction(&mut self) -> Result<Transaction<'_>, Error> {
        self.execute("BEGIN", &[])?;
        Ok(Transaction { connection: self, open: true })
    }
}

/// # Safety
/// The indexes must be below the counts of the result.
unsafe fn read(result: &Handle, row: usize, column: usize) -> Result<Value, Error> {
    let check = |status, value| match status {
        0 => Ok(value),
        _ => Err(Error { status, detail: 0, message: "A value could not be read".into() }),
    };
    // SAFETY: the caller checked the indexes, and the output variables live long enough.
    unsafe {
        match ffi::ugarit_result_value_type(result.0, row, column) {
            0 => Ok(Value::Null),
            1 => {
                let mut value = 0;
                let status = ffi::ugarit_result_get_bool(result.0, row, column, &mut value);
                check(status, Value::Bool(value != 0))
            }
            2 => {
                let mut value = 0;
                let status = ffi::ugarit_result_get_int64(result.0, row, column, &mut value);
                check(status, Value::Int(value))
            }
            3 => {
                let mut value = 0.0;
                let status = ffi::ugarit_result_get_double(result.0, row, column, &mut value);
                check(status, Value::Double(value))
            }
            _ => {
                let (mut data, mut size) = (ptr::null(), 0);
                let status = ffi::ugarit_result_get_text(result.0, row, column, &mut data, &mut size);
                let bytes = if status != 0 || size == 0 { &[][..] } else { std::slice::from_raw_parts(data.cast::<u8>(), size) };
                let blob = ffi::ugarit_result_column_type(result.0, column) == 4;
                check(status, if blob { Value::Bytes(bytes.to_vec()) } else { Value::Text(String::from_utf8_lossy(bytes).into_owned()) })
            }
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.open.0.lock().unwrap_or_else(PoisonError::into_inner).take();
        // SAFETY: the client came from ugarit_client_connect and is closed once.
        unsafe { ffi::ugarit_client_close(self.client) }
    }
}

/// An open transaction. Use it like the connection.
#[derive(Debug)]
pub struct Transaction<'a> {
    connection: &'a mut Connection,
    open: bool,
}

impl Transaction<'_> {
    pub fn commit(mut self) -> Result<(), Error> {
        self.open = false; // The server ends the transaction even if COMMIT fails.
        self.connection.execute("COMMIT", &[]).map(drop)
    }

    pub fn rollback(mut self) -> Result<(), Error> {
        self.open = false;
        self.connection.execute("ROLLBACK", &[]).map(drop)
    }
}

impl Deref for Transaction<'_> {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        self.connection
    }
}

impl DerefMut for Transaction<'_> {
    fn deref_mut(&mut self) -> &mut Connection {
        self.connection
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if self.open {
            let _ = self.connection.execute("ROLLBACK", &[]);
        }
    }
}

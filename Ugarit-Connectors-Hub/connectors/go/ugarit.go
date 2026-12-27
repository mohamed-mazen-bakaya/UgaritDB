// Package ugarit is a database/sql driver for UgaritDB, over the client library
// ugarit_client. Importing it registers the driver "ugarit".
//
// An address looks like ugarit://user:password@host:5433?ca=server.crt. The
// other settings are cert, key and timeout, in seconds. DECIMAL, DATE and
// TIMESTAMP values are returned as strings.
//
// An address can name the servers of a cluster: ugarit://user:password@db1,db2:5434?ca=server.crt.
// The setting target says which of them a connection wants: main takes changes and
// is the default for several servers, standby and prefer-standby are for queries,
// and any spreads the connections over all. When the main server stops, database/sql
// connects to the next one.
package ugarit

/*
#cgo LDFLAGS: -lugarit_client
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
typedef int32_t ugarit_status_t;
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
ugarit_status_t ugarit_client_connect_target(const ugarit_connect_options_t *opts, int32_t target, ugarit_client_t **out_client);
int ugarit_client_is_open(const ugarit_client_t *client);
ugarit_status_t ugarit_client_execute(ugarit_client_t *client, const char *sql, size_t sql_len, ugarit_result_t **out_result);
ugarit_status_t ugarit_client_cancel(ugarit_client_t *client);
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
*/
import "C"

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unsafe"
)

// Status codes of the client library, for Error.Status.
const (
	StatusInvalidArgument  = 1
	StatusNotFound         = 2
	StatusAlreadyExists    = 3
	StatusIO               = 4
	StatusPermissionDenied = 6
	StatusWriteBusy        = 7 // Another transaction changed the same row. Try again.
	StatusStaleSnapshot    = 8
	StatusPoisoned         = 9
	StatusLimitExceeded    = 10
	StatusTLS              = 11
	StatusReadOnly         = 14 // The server is a standby of a cluster
)

// Error is what the server or the client library reported.
type Error struct {
	Status  int
	Detail  uint32
	Message string
}

func (e *Error) Error() string {
	return fmt.Sprintf("ugarit: %s (status %d)", e.Message, e.Status)
}

// Config holds the settings of a connection. CAFile is the certificate that the
// server is checked against. Host can name the servers of a cluster: db1,db2:5434.
// Target is main, standby, prefer-standby, any or empty.
type Config struct {
	Host, User, Password, CAFile, CertFile, KeyFile string
	Port                                            uint16
	Timeout                                         time.Duration
	Target                                          string
}

// ParseURL reads an address such as ugarit://user:password@host:5433?ca=server.crt.
func ParseURL(address string) (Config, error) {
	config := Config{Host: "127.0.0.1", Port: 5433, Timeout: 30 * time.Second}
	// url.Parse does not know several servers.
	servers := ""
	if start := strings.Index(address, "://"); start >= 0 {
		start += len("://")
		end := start + len(address[start:])
		if length := strings.IndexAny(address[start:], "/?#"); length >= 0 {
			end = start + length
		}
		start += strings.LastIndexByte(address[start:end], '@') + 1
		if strings.Contains(address[start:end], ",") {
			servers = address[start:end]
			address = address[:start] + address[end:]
		}
	}
	parsed, err := url.Parse(address)
	if err != nil {
		// The error of url.Parse would show the password.
		return config, errors.New("ugarit: the address is not valid")
	}
	if parsed.Scheme != "ugarit" {
		return config, errors.New("ugarit: the address must start with ugarit://")
	}
	if parsed.Hostname() != "" {
		config.Host = parsed.Hostname()
	}
	if parsed.Port() != "" {
		port, err := strconv.ParseUint(parsed.Port(), 10, 16)
		if err != nil {
			return config, errors.New("ugarit: the port is not valid")
		}
		config.Port = uint16(port)
	}
	if servers != "" {
		config.Host = servers
	}
	config.User = parsed.User.Username()
	config.Password, _ = parsed.User.Password()
	for name, values := range parsed.Query() {
		value := values[len(values)-1]
		switch name {
		case "ca":
			config.CAFile = value
		case "cert":
			config.CertFile = value
		case "key":
			config.KeyFile = value
		case "target":
			config.Target = value
		case "timeout":
			seconds, err := strconv.ParseUint(value, 10, 20)
			if err != nil {
				return config, errors.New("ugarit: timeout is not valid")
			}
			config.Timeout = time.Duration(seconds) * time.Second
		default:
			return config, fmt.Errorf("ugarit: unknown setting %q", name)
		}
	}
	return config, nil
}

type ugaritDriver struct{}

func init() { sql.Register("ugarit", ugaritDriver{}) }

func (d ugaritDriver) Open(address string) (driver.Conn, error) {
	connector, err := d.OpenConnector(address)
	if err != nil {
		return nil, err
	}
	return connector.Connect(context.Background())
}

func (ugaritDriver) OpenConnector(address string) (driver.Connector, error) {
	config, err := ParseURL(address)
	if err != nil {
		return nil, err
	}
	return NewConnector(config), nil
}

type connector struct{ config Config }

// NewConnector is for sql.OpenDB, when the settings do not come as an address.
func NewConnector(config Config) driver.Connector { return connector{config} }

func (c connector) Driver() driver.Driver { return ugaritDriver{} }

func (c connector) Connect(ctx context.Context) (driver.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	version := uint32(C.ugarit_client_abi_version())
	if version>>16 != 1 || version>>8&0xff < 3 {
		return nil, fmt.Errorf("ugarit: the client library has the ABI %d.%d, but 1.3 is needed", version>>16, version>>8&0xff)
	}
	config := c.config
	if config.User == "" || config.Password == "" || config.CAFile == "" {
		return nil, errors.New("ugarit: user, password and ca are required")
	}
	target, known := map[string]C.int32_t{"any": 0, "main": 1, "standby": 2, "prefer-standby": 3}[config.Target]
	if !known {
		if config.Target != "" {
			return nil, errors.New("ugarit: target is main, standby, prefer-standby or any")
		}
		if strings.Contains(config.Host, ",") {
			target = 1
		}
	}
	if deadline, ok := ctx.Deadline(); ok {
		if left := time.Until(deadline); config.Timeout <= 0 || left < config.Timeout {
			config.Timeout = left
		}
	}
	var options C.ugarit_connect_options_t
	var texts []*C.char
	defer func() {
		for _, text := range texts {
			C.free(unsafe.Pointer(text))
		}
	}()
	for _, field := range []struct {
		target **C.char
		value  string
	}{{&options.host, config.Host}, {&options.ca_file, config.CAFile}, {&options.client_cert_file, config.CertFile},
		{&options.client_key_file, config.KeyFile}, {&options.username, config.User}, {&options.password, config.Password}} {
		if strings.IndexByte(field.value, 0) >= 0 {
			return nil, errors.New("ugarit: a setting contains a zero byte")
		}
		if field.value != "" {
			text := C.CString(field.value)
			texts = append(texts, text)
			*field.target = text
		}
	}
	options.port = C.uint16_t(config.Port)
	options.io_timeout_ms = C.uint32_t(min(max(config.Timeout.Milliseconds(), 1), math.MaxInt32))
	var client *C.ugarit_client_t
	if status := C.ugarit_client_connect_target(&options, target, &client); status != 0 {
		message := "could not connect"
		if status == StatusPermissionDenied {
			message = "the server refused the user name or the password"
		} else if status == StatusReadOnly {
			message = "none of the servers takes changes at this moment"
		}
		return nil, &Error{Status: int(status), Message: message}
	}
	return &conn{client: client}, nil
}

const detailCancelled = 100

type conn struct {
	client *C.ugarit_client_t
	broken bool
	open   bool // A transaction is open.
}

func (c *conn) run(ctx context.Context, query string, args []driver.NamedValue) (*C.ugarit_result_t, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.client == nil || c.broken {
		return nil, driver.ErrBadConn
	}
	text, err := bind(query, args)
	if err != nil {
		return nil, err
	}
	if text == "" {
		return nil, &Error{Status: StatusInvalidArgument, Message: "the statement is empty"}
	}
	data := C.CString(text)
	defer C.free(unsafe.Pointer(data))
	var result *C.ugarit_result_t
	finished, watched := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(watched)
		select {
		case <-finished:
			return
		case <-ctx.Done():
		}
		for { // Again and again, because the statement may not have started yet.
			C.ugarit_client_cancel(c.client)
			select {
			case <-finished:
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	status := C.ugarit_client_execute(c.client, data, C.size_t(len(text)), &result)
	close(finished)
	<-watched
	if status == 0 {
		return result, nil
	}
	var detail C.uint32_t
	var message [4200]C.char
	C.ugarit_client_last_error(c.client, &detail, &message[0], C.size_t(len(message)))
	if status == StatusIO || C.ugarit_client_is_open(c.client) == 0 {
		c.broken = true // database/sql opens a new connection. The statement is not repeated, as it may have run.
	}
	if detail == detailCancelled && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, &Error{Status: int(status), Detail: uint32(detail), Message: C.GoString(&message[0])}
}

func (c *conn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	result, err := c.run(ctx, query, args)
	if err != nil {
		return nil, err
	}
	defer C.ugarit_result_free(result)
	return affected(C.ugarit_result_affected_rows(result)), nil
}

func (c *conn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	result, err := c.run(ctx, query, args)
	if err != nil {
		return nil, err
	}
	out := &rows{result: result, count: int(C.ugarit_result_row_count(result))}
	for i := 0; i < int(C.ugarit_result_column_count(result)); i++ {
		out.names = append(out.names, C.GoString(C.ugarit_result_column_name(result, C.size_t(i))))
	}
	return out, nil
}

func (c *conn) Prepare(query string) (driver.Stmt, error) {
	return &stmt{conn: c, query: query, count: strings.Count(replace(query, func() string { return "\x00" }), "\x00")}, nil
}

func (c *conn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

// BeginTx starts a transaction with snapshot isolation.
func (c *conn) BeginTx(ctx context.Context, options driver.TxOptions) (driver.Tx, error) {
	switch sql.IsolationLevel(options.Isolation) {
	case sql.LevelDefault, sql.LevelReadUncommitted, sql.LevelReadCommitted, sql.LevelRepeatableRead, sql.LevelSnapshot:
	default:
		return nil, errors.New("ugarit: this isolation level is not supported")
	}
	if options.ReadOnly {
		return nil, errors.New("ugarit: read-only transactions are not supported")
	}
	if _, err := c.ExecContext(ctx, "BEGIN", nil); err != nil {
		return nil, err
	}
	c.open = true
	return tx{c}, nil
}

func (c *conn) Ping(ctx context.Context) error {
	_, err := c.ExecContext(ctx, "SELECT 1", nil)
	if err != nil && c.broken {
		return driver.ErrBadConn
	}
	return err
}

func (c *conn) IsValid() bool { return c.client != nil && !c.broken && !c.open }

func (c *conn) Close() error {
	if c.client != nil {
		C.ugarit_client_close(c.client) // The server rolls back an open transaction.
		c.client = nil
	}
	return nil
}

// CheckNamedValue lets database/sql turn a value into one of its basic types.
func (c *conn) CheckNamedValue(value *driver.NamedValue) error {
	converted, err := driver.DefaultParameterConverter.ConvertValue(value.Value)
	if err != nil {
		return err
	}
	value.Value = converted
	_, err = literal(converted)
	return err
}

type tx struct{ conn *conn }

func (t tx) end(command string) error {
	_, err := t.conn.ExecContext(context.Background(), command, nil)
	t.conn.open = false // The server ends the transaction even if COMMIT fails.
	return err
}

func (t tx) Commit() error   { return t.end("COMMIT") }
func (t tx) Rollback() error { return t.end("ROLLBACK") }

type affected int64

func (affected) LastInsertId() (int64, error) {
	return 0, errors.New("ugarit: UgaritDB does not make keys by itself")
}
func (a affected) RowsAffected() (int64, error) { return int64(a), nil }

type stmt struct {
	conn  *conn
	query string
	count int
}

func (s *stmt) Close() error  { return nil }
func (s *stmt) NumInput() int { return s.count }

func named(args []driver.Value) []driver.NamedValue {
	out := make([]driver.NamedValue, len(args))
	for i, value := range args {
		out[i] = driver.NamedValue{Ordinal: i + 1, Value: value}
	}
	return out
}

func (s *stmt) Exec(args []driver.Value) (driver.Result, error) {
	return s.ExecContext(context.Background(), named(args))
}
func (s *stmt) Query(args []driver.Value) (driver.Rows, error) {
	return s.QueryContext(context.Background(), named(args))
}
func (s *stmt) ExecContext(ctx context.Context, args []driver.NamedValue) (driver.Result, error) {
	return s.conn.ExecContext(ctx, s.query, args)
}
func (s *stmt) QueryContext(ctx context.Context, args []driver.NamedValue) (driver.Rows, error) {
	return s.conn.QueryContext(ctx, s.query, args)
}

type rows struct {
	result *C.ugarit_result_t
	names  []string
	next   int
	count  int
}

func (r *rows) Columns() []string { return r.names }

// ColumnTypeDatabaseTypeName is part of database/sql/driver.
func (r *rows) ColumnTypeDatabaseTypeName(index int) string {
	switch C.ugarit_result_column_type(r.result, C.size_t(index)) {
	case 1:
		return "BIGINT"
	case 2:
		return "DOUBLE"
	case 4:
		return "BLOB"
	case 5:
		return "BOOLEAN"
	}
	return "TEXT"
}

func (r *rows) Close() error {
	if r.result != nil {
		C.ugarit_result_free(r.result)
		r.result = nil
	}
	return nil
}

func (r *rows) Next(target []driver.Value) error {
	if r.result == nil || r.next >= r.count {
		return io.EOF
	}
	row := C.size_t(r.next)
	r.next++
	for i := range target {
		column := C.size_t(i)
		var status C.ugarit_status_t
		switch C.ugarit_result_value_type(r.result, row, column) {
		case 0:
			target[i] = nil
		case 1:
			var value C.int
			status = C.ugarit_result_get_bool(r.result, row, column, &value)
			target[i] = value != 0
		case 2:
			var value C.int64_t
			status = C.ugarit_result_get_int64(r.result, row, column, &value)
			target[i] = int64(value)
		case 3:
			var value C.double
			status = C.ugarit_result_get_double(r.result, row, column, &value)
			target[i] = float64(value)
		default:
			var data *C.char
			var size C.size_t
			status = C.ugarit_result_get_text(r.result, row, column, &data, &size)
			var value []byte
			if status == 0 && size != 0 {
				value = unsafe.Slice((*byte)(unsafe.Pointer(data)), int(size))
			}
			if C.ugarit_result_column_type(r.result, column) == 4 {
				target[i] = append([]byte{}, value...)
			} else {
				target[i] = string(value)
			}
		}
		if status != 0 {
			return &Error{Status: int(status), Message: "a value could not be read"}
		}
	}
	return nil
}

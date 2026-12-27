package ugarit

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"testing"
	"time"
)

func address(t *testing.T, password string) string {
	t.Helper()
	host := os.Getenv("UGARIT_TEST_HOST")
	if host == "" {
		t.Skip("no server: start this with tests/with_server.py")
	}
	return (&url.URL{Scheme: "ugarit", User: url.UserPassword(os.Getenv("UGARIT_TEST_USER"), password),
		Host: host + ":" + os.Getenv("UGARIT_TEST_PORT"), RawQuery: url.Values{"ca": {os.Getenv("UGARIT_TEST_CA")}}.Encode()}).String()
}

func open(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("ugarit", address(t, os.Getenv("UGARIT_TEST_PASSWORD")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func must(t *testing.T, db interface {
	Exec(string, ...any) (sql.Result, error)
}, query string, args ...any) int64 {
	t.Helper()
	result, err := db.Exec(query, args...)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	count, _ := result.RowsAffected()
	return count
}

func status(err error) int {
	var failure *Error
	if errors.As(err, &failure) {
		return failure.Status
	}
	return -1
}

func TestValues(t *testing.T) {
	db := open(t)
	odd := "it's \"? -- /* */ \\ \u00e9\U0001f600\n"
	for _, kind := range []string{"ROW", "COLUMN"} {
		table := "go_values_" + kind
		must(t, db, "CREATE "+kind+" TABLE "+table+" (id BIGINT PRIMARY KEY, d DOUBLE, t TEXT, b BOOLEAN, m DECIMAL(10,2), ts TIMESTAMP)")
		moment := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
		if n := must(t, db, "INSERT INTO "+table+" VALUES (?, ?, ?, ?, ?, ?), (2, 3, '', NULL, NULL, NULL)",
			int64(math.MinInt64), -math.MaxFloat64, odd, true, "-12.30", moment); n != 2 {
			t.Fatalf("%d rows", n)
		}
		var id int64
		var d float64
		var text, m, ts string
		var b bool
		if err := db.QueryRow("SELECT * FROM "+table+" WHERE id < ?", 0).Scan(&id, &d, &text, &b, &m, &ts); err != nil {
			t.Fatal(err)
		}
		if id != math.MinInt64 || d != -math.MaxFloat64 || text != odd || !b || m != "-12.30" || ts != "2026-01-02 03:04:05" {
			t.Fatal(id, d, text, b, m, ts)
		}
		var none sql.NullBool
		if err := db.QueryRow("SELECT t, b FROM "+table+" WHERE id = 2").Scan(&text, &none); err != nil || text != "" || none.Valid {
			t.Fatal(err, text, none)
		}
	}
	for _, bad := range []any{math.NaN(), math.Inf(1)} {
		if _, err := db.Exec("SELECT ?", bad); err == nil {
			t.Fatalf("%v was accepted", bad)
		}
	}
}

func TestBinary(t *testing.T) {
	db := open(t)
	data := []byte("\x00\xff'\\\n")
	for _, kind := range []string{"ROW", "COLUMN"} {
		table := "go_blob_" + kind
		must(t, db, "CREATE "+kind+" TABLE "+table+" (id BIGINT PRIMARY KEY, b BLOB)")
		must(t, db, "INSERT INTO "+table+" VALUES (1, ?), (2, ?), (3, ?)", data, []byte{}, []byte(nil))
		for id, want := range map[int][]byte{1: data, 2: {}, 3: nil} {
			var got []byte
			if err := db.QueryRow("SELECT b FROM "+table+" WHERE id = ?", id).Scan(&got); err != nil || !bytes.Equal(got, want) || (got == nil) != (want == nil) {
				t.Fatal(id, err, got)
			}
		}
	}
}

func TestCancel(t *testing.T) {
	db := open(t)
	db.SetMaxOpenConns(1)
	must(t, db, "CREATE TABLE go_many (id BIGINT PRIMARY KEY)")
	must(t, db, "INSERT INTO go_many VALUES (0)"+func() (out string) {
		for i := 1; i < 300; i++ {
			out += fmt.Sprintf(", (%d)", i)
		}
		return out
	}())
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := db.ExecContext(ctx, "SELECT COUNT(*) FROM go_many a WHERE (SELECT COUNT(*) FROM go_many b JOIN go_many c ON b.id < c.id WHERE b.id > a.id) > 5")
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 10*time.Second {
		t.Fatal(err, time.Since(start))
	}
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM go_many").Scan(&n); err != nil || n != 300 {
		t.Fatal(err, n)
	}
}

func TestParameters(t *testing.T) {
	db := open(t)
	must(t, db, "CREATE TABLE go_odd (id BIGINT PRIMARY KEY, \"what?\" TEXT)")
	evil := "'); DROP TABLE x; --"
	must(t, db, "INSERT INTO go_odd (id, \"what?\") VALUES (?, ?) -- really?\n", 1, evil)
	statement, err := db.Prepare("SELECT \"what?\", '?' /* ? */ FROM go_odd WHERE \"what?\" = ?")
	if err != nil {
		t.Fatal(err)
	}
	defer statement.Close()
	var got, mark string
	if err := statement.QueryRow(evil).Scan(&got, &mark); err != nil || got != evil || mark != "?" {
		t.Fatal(err, got, mark)
	}
	var number int
	if err := db.QueryRow("SELECT 5 -?", -3).Scan(&number); err != nil || number != 8 {
		t.Fatal(err, number)
	}
	for _, args := range [][]any{{}, {1, 2}, {sql.Named("a", 1)}} {
		if _, err := db.Exec("SELECT ?", args...); err == nil {
			t.Fatalf("%v was accepted", args)
		}
	}
}

func TestTransactions(t *testing.T) {
	db := open(t)
	must(t, db, "CREATE TABLE go_tx (id BIGINT PRIMARY KEY)")
	count := func() (n int) {
		if err := db.QueryRow("SELECT COUNT(*) FROM go_tx").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, commit := range []bool{false, true} {
		change, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		must(t, change, "INSERT INTO go_tx VALUES (1)")
		if n := count(); n != 0 {
			t.Fatalf("another connection sees %d rows", n)
		}
		if commit {
			err = change.Commit()
		} else {
			err = change.Rollback()
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := count(); n != 1 {
		t.Fatalf("%d rows", n)
	}
	if _, err := db.BeginTx(context.Background(), &sql.TxOptions{Isolation: sql.LevelSerializable}); err == nil {
		t.Fatal("serializable was accepted")
	}
}

func TestErrors(t *testing.T) {
	db := open(t)
	if _, err := db.Query("SELECT * FROM no_such_table_go"); status(err) != StatusNotFound {
		t.Fatal(err)
	}
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := db.ExecContext(stopped, "SELECT 1"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := db.Ping(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"postgres://a", "ugarit://a:b@c?x=y", "ugarit://a:b@c:99999", "ugarit://a:b@c?timeout=x"} {
		if _, err := ParseURL(bad); err == nil {
			t.Fatalf("%s was accepted", bad)
		}
	}
}

func TestAddresses(t *testing.T) {
	config, err := ParseURL("ugarit://a:b%2Cc@db1,db2:5434,[::1]:5435/?ca=d,e&target=standby")
	if err != nil || config.Host != "db1,db2:5434,[::1]:5435" || config.Port != 5433 || config.Password != "b,c" ||
		config.CAFile != "d,e" || config.Target != "standby" {
		t.Fatal(config.Host, config.Port, config.Target, err)
	}
}

// With tests/with_cluster.py: three servers, and the main one stops.
func TestCluster(t *testing.T) {
	servers := os.Getenv("UGARIT_TEST_CLUSTER")
	if servers == "" {
		t.Skip("no cluster: start this with tests/with_cluster.py")
	}
	to := func(target string) *sql.DB {
		db := sql.OpenDB(NewConnector(Config{Host: servers, User: os.Getenv("UGARIT_TEST_USER"), Password: os.Getenv("UGARIT_TEST_PASSWORD"),
			CAFile: os.Getenv("UGARIT_TEST_CA"), Port: 1, Timeout: 30 * time.Second, Target: target}))
		t.Cleanup(func() { db.Close() })
		return db
	}
	number := func(db *sql.DB, query string) (out int64) {
		if err := db.QueryRow(query).Scan(&out); err != nil {
			t.Fatal(query, err)
		}
		return
	}
	main, standby := to(""), to("standby")
	must(t, main, "CREATE TABLE go_cluster (id BIGINT PRIMARY KEY)")
	must(t, main, "INSERT INTO go_cluster VALUES (1)")
	if number(standby, "SELECT COUNT(*) FROM sales.orders") != 1000 {
		t.Fatal("not all orders")
	}
	if _, err := standby.Exec("INSERT INTO go_cluster VALUES (2)"); status(err) != StatusReadOnly {
		t.Fatal(err)
	}
	if err := to("all").Ping(); err == nil {
		t.Fatal("an unknown target was accepted")
	}

	fmt.Println("KILL")
	line := make([]byte, 7)
	if _, err := io.ReadFull(os.Stdin, line); err != nil || string(line) != "KILLED\n" {
		t.Fatal(string(line), err)
	}
	if _, err := main.Exec("INSERT INTO go_cluster VALUES (3)"); err == nil {
		t.Fatal("the main server is gone")
	}
	// The pool finds the next one by itself.
	must(t, main, "INSERT INTO go_cluster VALUES (4)")
	if number(main, "SELECT COUNT(*) FROM go_cluster") != 2 {
		t.Fatal("not the rows that were written")
	}
}

// The last test, because the server then delays logins from this address.
func TestZWrongPassword(t *testing.T) {
	db, err := sql.Open("ugarit", address(t, "wrong-password-1"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Ping(); status(err) != StatusPermissionDenied {
		t.Fatal(err)
	}
}

//! The crate against a running server. Start it with tests/with_server.py.
use ugarit::{Config, Connection, Error, Target, Value};

fn config() -> Config {
    let setting = |name: &str| std::env::var(format!("UGARIT_TEST_{name}")).expect("start this with tests/with_server.py");
    let mut out = Config::new(&setting("HOST"), &setting("USER"), &setting("PASSWORD"), &setting("CA"));
    out.port = setting("PORT").parse().unwrap();
    out
}

fn count(db: &mut Connection) -> Option<i64> {
    db.query("SELECT COUNT(*) FROM rs_tx", &[]).unwrap().rows[0][0].as_i64()
}

fn values(db: &mut Connection) {
    let odd = "it's \"? -- /* */ \\ \u{e9}\u{1f600}\n";
    for kind in ["ROW", "COLUMN"] {
        let table = format!("rs_values_{kind}");
        db.execute(&format!("CREATE {kind} TABLE {table} (id BIGINT PRIMARY KEY, d DOUBLE, t TEXT, b BOOLEAN, m DECIMAL(10,2), dt DATE)"), &[]).unwrap();
        for row in [
            [i64::MIN.into(), f64::MIN.into(), odd.into(), true.into(), "-12.30".into(), "2026-01-02".into()],
            [i64::MAX.into(), 1e-7.into(), "".into(), false.into(), Value::Null, None::<&str>.into()],
            [0.into(), 3.0.into(), "x".into(), Value::Null, Value::Null, Value::Null],
        ] {
            assert_eq!(db.execute(&format!("INSERT INTO {table} VALUES (?, ?, ?, ?, ?, ?)"), &row).unwrap(), 1);
            let got = db.query(&format!("SELECT * FROM {table} WHERE id = ?"), &row[..1]).unwrap();
            assert_eq!(got.columns, ["id", "d", "t", "b", "m", "dt"]);
            assert_eq!(got.rows, [row]);
        }
    }
    assert_eq!(db.query("SELECT 5 -?", &[(-3).into()]).unwrap().rows, [[Value::Int(8)]]);
}

fn transactions(db: &mut Connection) {
    db.execute("CREATE TABLE rs_tx (id BIGINT PRIMARY KEY)", &[]).unwrap();
    let mut other = config().connect().unwrap();
    let mut change = db.transaction().unwrap();
    change.execute("INSERT INTO rs_tx VALUES (1)", &[]).unwrap();
    assert_eq!(count(&mut other), Some(0));
    drop(change);
    assert_eq!(count(db), Some(0));
    let mut change = db.transaction().unwrap();
    change.execute("INSERT INTO rs_tx VALUES (2)", &[]).unwrap();
    change.commit().unwrap();
    assert_eq!(count(&mut other), Some(1));
}

fn binary_and_cancel(db: &mut Connection) {
    let data = b"\x00\xff'\\\n";
    db.execute("CREATE TABLE rs_blob (id BIGINT PRIMARY KEY, b BLOB)", &[]).unwrap();
    db.execute("INSERT INTO rs_blob VALUES (1, ?), (2, ?)", &[data[..].into(), Vec::<u8>::new().into()]).unwrap();
    let rows = db.query("SELECT b FROM rs_blob ORDER BY id", &[]).unwrap().rows;
    assert_eq!((rows[0][0].as_bytes(), rows[1][0].as_bytes()), (Some(&data[..]), Some(&[][..])));

    db.execute("CREATE TABLE rs_many (id BIGINT PRIMARY KEY)", &[]).unwrap();
    let many: Vec<String> = (0..300).map(|i| format!("({i})")).collect();
    db.execute(&format!("INSERT INTO rs_many VALUES {}", many.join(", ")), &[]).unwrap();
    let canceller = db.canceller();
    canceller.cancel(); // Nothing runs.
    let start = std::time::Instant::now();
    let other = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(300));
        canceller.cancel();
    });
    let endless = "SELECT COUNT(*) FROM rs_many a WHERE (SELECT COUNT(*) FROM rs_many b JOIN rs_many c ON b.id < c.id WHERE b.id > a.id) > 5";
    assert!(db.query(endless, &[]).unwrap_err().is_cancelled() && start.elapsed().as_secs() < 10);
    other.join().unwrap();
    assert_eq!(db.query("SELECT COUNT(*) FROM rs_many", &[]).unwrap().rows[0][0].as_i64(), Some(300));
}

/// With tests/with_cluster.py: three servers, and the main one stops.
fn cluster(servers: String) {
    let to = |target| Config { host: servers.clone(), target, ..config() };
    let mut main = to(None).connect().unwrap();
    let mut standby = to(Some(Target::Standby)).connect().unwrap();
    assert_ne!(main.server(), standby.server());
    main.execute("CREATE TABLE rs_tx (id BIGINT PRIMARY KEY)", &[]).unwrap();
    main.execute("INSERT INTO rs_tx VALUES (1)", &[]).unwrap();
    assert_eq!(standby.query("SELECT COUNT(*) FROM sales.orders", &[]).unwrap().rows, [[Value::Int(1000)]]);
    assert_eq!(standby.execute("INSERT INTO rs_tx VALUES (2)", &[]).unwrap_err().status, Error::READ_ONLY);
    assert!(standby.is_open());
    let alone = Config { target: Some(Target::Main), ..config() };
    assert_eq!(alone.connect().unwrap_err().status, Error::READ_ONLY);

    // The test harness of Rust keeps back what println! writes.
    use std::io::Write;
    writeln!(std::io::stdout(), "\nKILL").unwrap();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).unwrap();
    assert_eq!(line, "KILLED\n");
    main.execute("INSERT INTO rs_tx VALUES (3)", &[]).unwrap_err();
    assert!(!main.is_open());
    main = to(None).connect().unwrap();
    main.execute("INSERT INTO rs_tx VALUES (4)", &[]).unwrap();
    assert_eq!(count(&mut main), Some(2));
}

#[test]
fn against_the_server() {
    if let Ok(servers) = std::env::var("UGARIT_TEST_CLUSTER") {
        return cluster(servers);
    }
    let mut db = config().connect().unwrap();
    values(&mut db);
    transactions(&mut db);
    binary_and_cancel(&mut db);
    assert_eq!(db.query("SELECT * FROM no_such_table_rs", &[]).unwrap_err().status, Error::NOT_FOUND);
    assert!(!format!("{:?}", config()).contains(&config().password));
    std::thread::spawn(move || db.execute("SELECT 1", &[]).unwrap()).join().unwrap();
    // Last, because the server then delays logins from this address.
    let wrong = Config { password: "wrong-password-1".into(), ..config() };
    assert_eq!(wrong.connect().unwrap_err().status, Error::PERMISSION_DENIED);
}

//! The crate against a running server. Start it with tests/with_server.py.
use ugarit::{Config, Connection, Error, Value};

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

#[test]
fn against_the_server() {
    let mut db = config().connect().unwrap();
    values(&mut db);
    transactions(&mut db);
    assert_eq!(db.query("SELECT * FROM no_such_table_rs", &[]).unwrap_err().status, Error::NOT_FOUND);
    assert!(!format!("{:?}", config()).contains(&config().password));
    std::thread::spawn(move || db.execute("SELECT 1", &[]).unwrap()).join().unwrap();
    // Last, because the server then delays logins from this address.
    let wrong = Config { password: "wrong-password-1".into(), ..config() };
    assert_eq!(wrong.connect().unwrap_err().status, Error::PERMISSION_DENIED);
}

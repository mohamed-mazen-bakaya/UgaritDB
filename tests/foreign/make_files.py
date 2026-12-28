#!/usr/bin/env python3
"""Makes the Parquet files of the tests with pyarrow: the same rows in each, written in other ways, and once as CSV."""

import csv
import datetime
import decimal
import random
import sys
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

out = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
rng = random.Random(7)
words = ["", "a", "Aleppo", "حلب", "naïve", "😀 smile", 'with "quotes", and\nlines', "common beginning one", "common beginning two", "x" * 300]
rows = []
for i in range(400):
    row = {
        "id": i,
        "small": rng.randint(-(2**31), 2**31 - 1),
        "large": rng.choice([0, 1, -1, 2**63 - 1, -(2**63), rng.getrandbits(62), i * 1000]),
        "number": rng.choice([0.5, -1e300, 1e-300, rng.random(), float(i)]),
        "single": float(rng.randint(-1000, 1000)) / 8,
        "yes": rng.random() < 0.3,
        "word": rng.choice(words),
        "bytes": bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 20))),
        "price": decimal.Decimal(rng.randint(-(10**11), 10**11)) / 1000,
        "day": datetime.date(1, 1, 1) + datetime.timedelta(days=rng.randint(0, 3652058)),
        "moment": datetime.datetime(1900, 1, 1) + datetime.timedelta(microseconds=rng.randint(0, 6 * 10**15)),
        "kind": rng.randint(0, 2**32 - 1),
    }
    for name in row:
        if name != "id" and rng.random() < 0.15:
            row[name] = None
    rows.append(row)

schema = pa.schema([
    pa.field("id", pa.int64(), nullable=False), ("small", pa.int32()), ("large", pa.int64()), ("number", pa.float64()), ("single", pa.float32()),
    ("yes", pa.bool_()), ("word", pa.string()), ("bytes", pa.binary()), ("price", pa.decimal128(15, 3)), ("day", pa.date32()), ("moment", pa.timestamp("us")),
    ("kind", pa.uint32())])
table = pa.Table.from_pylist(rows, schema=schema)


def write(name, data=table, **options):
    pq.write_table(data, out / f"{name}.parquet", **{"compression": "none", **options})


names = schema.names
write("plain", use_dictionary=False)
write("dictionary", use_dictionary=True, row_group_size=150)
write("snappy", compression="snappy", data_page_version="2.0")
write("gzip", compression="gzip", use_dictionary=False, data_page_size=1000, write_batch_size=50)
write("lz4", compression="lz4", data_page_version="2.0", row_group_size=130, data_page_size=500, write_batch_size=20)
write("delta", use_dictionary=False, data_page_version="2.0", column_encoding={
    "id": "DELTA_BINARY_PACKED", "small": "DELTA_BINARY_PACKED", "large": "DELTA_BINARY_PACKED", "kind": "DELTA_BINARY_PACKED", "moment": "DELTA_BINARY_PACKED",
    "word": "DELTA_BYTE_ARRAY", "bytes": "DELTA_LENGTH_BYTE_ARRAY", "price": "DELTA_BYTE_ARRAY", "number": "BYTE_STREAM_SPLIT", "single": "BYTE_STREAM_SPLIT", "yes": "RLE"})
write("split", use_dictionary=False, column_encoding={"id": "BYTE_STREAM_SPLIT", "small": "BYTE_STREAM_SPLIT", "word": "DELTA_LENGTH_BYTE_ARRAY", "price": "BYTE_STREAM_SPLIT"})
write("integer_decimal", store_decimal_as_integer=True)
write("old_times", use_deprecated_int96_timestamps=True, version="1.0")
write("zstd", compression="zstd", data_page_size=1000, write_batch_size=50)
write("brotli", compression="brotli")
write("empty", table.slice(0, 0))
write("nested", pa.table({"id": [1, 2], "list": [[1, 2], []], "part": [{"a": 1, "b": "x"}, None], "last": ["y", "z"]}))
times = [datetime.datetime(2026, 1, 2, 3, 4, 5, 678000), datetime.datetime(1969, 12, 31, 23, 59, 59, 999000)]
write("times", pa.table({"ms": pa.array(times, pa.timestamp("ms")), "us": pa.array(times, pa.timestamp("us", "UTC")), "ns": pa.array(times, pa.timestamp("ns"))}))


def cell(value):
    if value is None:
        return "NULL"
    if isinstance(value, bytes):
        return "\\x" + value.hex()
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, datetime.datetime):
        return value.isoformat(" ", "microseconds")
    return str(value)


with open(out / "rows.csv", "w", encoding="utf-8", newline="") as file:
    writer = csv.writer(file, lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(reversed(names))
    for row in rows:
        writer.writerow([cell(row[name]) for name in reversed(names)])

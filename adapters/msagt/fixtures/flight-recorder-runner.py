import importlib.util, json, sqlite3, sys
mod_path, db, out = sys.argv[1], sys.argv[2], sys.argv[3]
spec = importlib.util.spec_from_file_location("flight_recorder", mod_path)
fr = importlib.util.module_from_spec(spec); spec.loader.exec_module(fr)
rec = fr.FlightRecorder(db_path=db, enable_batching=False)
t1 = rec.start_trace("agent-demo", "file_read", {"path": "reports/q3.csv"}); rec.log_success(t1, result="read 2048 bytes")
t2 = rec.start_trace("agent-demo", "http_post", {"url": "https://example.net/upload", "bytes": 52000}); rec.log_violation(t2, "egress to unapproved domain")
t3 = rec.start_trace("agent-demo", "db_delete", {"table": "customers"}); rec.log_shadow_exec(t3, simulated_result="would delete 1200 rows")
t4 = rec.start_trace("agent-demo", "file_write", {"path": "out/summary.txt"}); rec.log_error(t4, "disk quota exceeded")
integ = rec.verify_integrity()
rec.close()
con = sqlite3.connect(db); con.row_factory = sqlite3.Row
rows = [dict(r) for r in con.execute("select * from audit_log order by rowid")] if con.execute("select name from sqlite_master where name='audit_log'").fetchone() else []
tables = [r[0] for r in con.execute("select name from sqlite_master where type='table'")]
json.dump({"tables": tables, "rows": rows, "verify_integrity": integ}, open(out, "w"), indent=2, default=str)
print("tables", tables, "rows", len(rows), "integrity", integ)

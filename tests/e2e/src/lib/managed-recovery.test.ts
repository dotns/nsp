import { expect, test } from "bun:test";
import { Database } from "bun:sqlite";
import { stageResumeSql } from "./managed-recovery.ts";

test("interrupted receipt preserves completed work and completed item outcomes", () => {
  const db = new Database(":memory:");
  try {
    db.exec(`PRAGMA foreign_keys=ON;
      CREATE TABLE managed_config_work(id INTEGER PRIMARY KEY AUTOINCREMENT, cursor TEXT NOT NULL, kind TEXT NOT NULL, sealed_payload BLOB NOT NULL, completed INTEGER NOT NULL DEFAULT 0);
      CREATE TABLE managed_work_items(work_id INTEGER NOT NULL REFERENCES managed_config_work(id), section TEXT NOT NULL, user_id TEXT NOT NULL, rule_id TEXT NOT NULL, attempted INTEGER NOT NULL DEFAULT 0, result TEXT, PRIMARY KEY(work_id,section,user_id,rule_id));
      CREATE TABLE users(id TEXT PRIMARY KEY);
      INSERT INTO managed_config_work VALUES(1,' full|cursor ','full',X'0102',1),(2,' full|cursor ','delta',X'0304',1),(3,'later','delta',X'0506',1);
      INSERT INTO managed_work_items VALUES(1,'user','completed','',1,'completed'),(1,'user','unfinished','',1,'completed'),(2,'settings','','',1,'runtime_failure');
      INSERT INTO users VALUES('completed'),('unfinished');`);
    const completed = db.query("SELECT * FROM managed_config_work WHERE completed=1 ORDER BY id").all();
    const outcomes = db.query("SELECT * FROM managed_work_items WHERE attempted=1 ORDER BY work_id,section,user_id").all();
    db.exec(stageResumeSql(1, "unfinished"));
    expect(db.query("SELECT * FROM managed_config_work WHERE completed=1 ORDER BY id").all()).toEqual(completed);
    expect(db.query("SELECT * FROM managed_work_items WHERE attempted=1 AND work_id<=3 ORDER BY work_id,section,user_id").all()).toEqual(outcomes);
    expect(db.query("SELECT id,cursor,kind,sealed_payload FROM managed_config_work WHERE completed=0").all()).toEqual([{ id: 4, cursor: " full|cursor ", kind: "full", sealed_payload: new Uint8Array([1,2]) }]);
    expect(db.query("SELECT user_id FROM managed_work_items WHERE work_id=4 AND attempted=0").all()).toEqual([{ user_id: "unfinished" }]);
    expect(db.query("SELECT result FROM managed_work_items WHERE work_id=4 AND user_id='completed'").get()).toEqual({ result: "completed" });
    expect(db.query("SELECT id FROM users ORDER BY id").all()).toEqual([{ id: "completed" }]);
  } finally { db.close(); }
});

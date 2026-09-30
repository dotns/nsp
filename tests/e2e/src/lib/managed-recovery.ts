/** Clone a sealed receipt to stage interruption, leaving completed work intact. */
export function stageResumeSql(sourceId: number, userId: string): string {
  if (!Number.isSafeInteger(sourceId) || sourceId <= 0) throw new Error("invalid source receipt");
  const identity = `'${userId.replaceAll("'", "''")}'`;
  return `BEGIN IMMEDIATE;
    CREATE TEMP TABLE interrupted_receipt(id INTEGER);
    INSERT INTO managed_config_work(cursor,kind,sealed_payload)
      SELECT cursor,kind,sealed_payload FROM managed_config_work WHERE id=${sourceId} AND completed=1;
    INSERT INTO interrupted_receipt VALUES(last_insert_rowid());
    INSERT INTO managed_work_items(work_id,section,user_id,rule_id,attempted,result)
      SELECT (SELECT id FROM interrupted_receipt),section,user_id,rule_id,
        CASE WHEN section='user' AND user_id=${identity} THEN 0 ELSE attempted END,
        CASE WHEN section='user' AND user_id=${identity} THEN NULL ELSE result END
      FROM managed_work_items WHERE work_id=${sourceId};
    DELETE FROM users WHERE id=${identity};
    COMMIT;`;
}

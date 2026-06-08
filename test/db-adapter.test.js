const assert = require('node:assert/strict');
const { mkdtempSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { test } = require('node:test');

test('createDatabase exposes better-sqlite3-compatible helpers', () => {
  const { createDatabase } = require('../db');
  const dir = mkdtempSync(join(tmpdir(), 'r3con-db-'));

  try {
    const db = createDatabase(join(dir, 'app.db'));
    db.exec('CREATE TABLE sample (id INTEGER PRIMARY KEY, name TEXT NOT NULL)');

    const insert = db.prepare('INSERT INTO sample (name) VALUES (?)');
    const result = insert.run('host-a');

    assert.equal(result.changes, 1);
    assert.equal(db.prepare('SELECT name FROM sample WHERE id = ?').get(result.lastInsertRowid).name, 'host-a');
    assert.deepEqual(db.prepare('SELECT name FROM sample ORDER BY id').all(), [{ name: 'host-a' }]);

    db.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('initializeSchema creates the application tables', () => {
  const { createDatabase, initializeSchema } = require('../db');
  const dir = mkdtempSync(join(tmpdir(), 'r3con-schema-'));

  try {
    const db = createDatabase(join(dir, 'app.db'));
    initializeSchema(db);

    const tables = db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
      .all()
      .map((row) => row.name);

    assert.deepEqual(tables, ['CREDENTIALS', 'FILES', 'HOSTS', 'SCRIPTS', 'SERVICES', 'TAGS']);

    const credentialColumns = db.prepare('PRAGMA table_info(CREDENTIALS)').all().map((row) => row.name);
    assert.deepEqual(credentialColumns, [
      'id',
      'host_id',
      'service',
      'username',
      'password',
      'hash',
      'domain',
      'affected_host',
      'os',
      'notes',
      'created_at',
    ]);

    db.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

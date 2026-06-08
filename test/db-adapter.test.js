const assert = require('node:assert/strict');
const { mkdtempSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { test } = require('node:test');

test('importing database helpers does not open the application database', () => {
  const dbModulePath = require.resolve('../db');
  const adapterModulePath = require.resolve('../db/adapter');
  const sqliteModulePath = require.resolve('better-sqlite3');
  const originalDbModule = require.cache[dbModulePath];
  const originalAdapterModule = require.cache[adapterModulePath];
  const originalSqliteModule = require.cache[sqliteModulePath];
  let openCount = 0;

  function FakeDatabase() {
    openCount += 1;

    return {
      exec: () => {},
      prepare: () => ({
        all: () => [],
      }),
      transaction: (fn) => fn,
      close: () => {},
    };
  }

  delete require.cache[dbModulePath];
  delete require.cache[adapterModulePath];
  require.cache[sqliteModulePath] = {
    id: sqliteModulePath,
    filename: sqliteModulePath,
    loaded: true,
    exports: FakeDatabase,
  };

  try {
    const { createDatabase, initializeSchema } = require('../db');

    assert.equal(typeof createDatabase, 'function');
    assert.equal(typeof initializeSchema, 'function');
    assert.equal(openCount, 0);
  } finally {
    delete require.cache[dbModulePath];
    delete require.cache[adapterModulePath];
    if (originalDbModule) {
      require.cache[dbModulePath] = originalDbModule;
    }

    if (originalAdapterModule) {
      require.cache[adapterModulePath] = originalAdapterModule;
    }

    if (originalSqliteModule) {
      require.cache[sqliteModulePath] = originalSqliteModule;
    } else {
      delete require.cache[sqliteModulePath];
    }
  }
});

test('createDatabase returns the better-sqlite3 database instance without wrapping it', () => {
  const adapterModulePath = require.resolve('../db/adapter');
  const sqliteModulePath = require.resolve('better-sqlite3');
  const originalAdapterModule = require.cache[adapterModulePath];
  const originalSqliteModule = require.cache[sqliteModulePath];
  const instances = [];

  class FakeDatabase {
    constructor(filename) {
      this.filename = filename;
      this.pragma = () => [];
      instances.push(this);
    }
  }

  delete require.cache[adapterModulePath];
  require.cache[sqliteModulePath] = {
    id: sqliteModulePath,
    filename: sqliteModulePath,
    loaded: true,
    exports: FakeDatabase,
  };

  try {
    const { createDatabase } = require('../db/adapter');
    const db = createDatabase('/tmp/r3con-test.db');

    assert.equal(db, instances[0]);
    assert.equal(db.filename, '/tmp/r3con-test.db');
    assert.equal(typeof db.pragma, 'function');
    assert.equal(db.raw, undefined);
  } finally {
    delete require.cache[adapterModulePath];
    if (originalAdapterModule) {
      require.cache[adapterModulePath] = originalAdapterModule;
    }

    if (originalSqliteModule) {
      require.cache[sqliteModulePath] = originalSqliteModule;
    } else {
      delete require.cache[sqliteModulePath];
    }
  }
});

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

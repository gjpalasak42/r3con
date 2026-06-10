const assert = require('node:assert/strict');
const { mkdtempSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join } = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const { test } = require('node:test');

test('importing database helpers does not open the application database', () => {
  const dbModulePath = require.resolve('../db');
  const adapterModulePath = require.resolve('../db/adapter');
  const originalDbModule = require.cache[dbModulePath];
  const originalAdapterModule = require.cache[adapterModulePath];
  let openCount = 0;

  delete require.cache[dbModulePath];
  require.cache[adapterModulePath] = {
    id: adapterModulePath,
    filename: adapterModulePath,
    loaded: true,
    exports: {
      createDatabase: () => {
        openCount += 1;
        return {};
      },
      initializeSchema: () => {},
    },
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
    } else {
      delete require.cache[adapterModulePath];
    }
  }
});

test('createDatabase returns a node:sqlite DatabaseSync instance', () => {
  const { createDatabase } = require('../db/adapter');
  const db = createDatabase(':memory:');

  try {
    assert.ok(db instanceof DatabaseSync);
    assert.equal(db.location(), null);
  } finally {
    db.close();
  }
});

test('createDatabase exposes synchronous sqlite helpers used by the routes', () => {
  const { createDatabase } = require('../db');
  const dir = mkdtempSync(join(tmpdir(), 'r3con-db-'));
  let db;

  try {
    db = createDatabase(join(dir, 'app.db'));
    db.exec('CREATE TABLE sample (id INTEGER PRIMARY KEY, name TEXT NOT NULL)');

    const insert = db.prepare('INSERT INTO sample (name) VALUES (?)');
    const result = insert.run('host-a');

    assert.equal(result.changes, 1);
    assert.equal(db.prepare('SELECT name FROM sample WHERE id = ?').get(result.lastInsertRowid).name, 'host-a');
    assert.deepEqual(db.prepare('SELECT name FROM sample ORDER BY id').all().map((row) => ({ ...row })), [{ name: 'host-a' }]);

  } finally {
    if (db) {
      db.close();
    }

    rmSync(dir, { recursive: true, force: true });
  }
});

test('package metadata does not depend on better-sqlite3', () => {
  const packageJson = require('../package.json');

  assert.equal(packageJson.dependencies['better-sqlite3'], undefined);
});

test('initializeSchema creates the application tables', () => {
  const { createDatabase, initializeSchema } = require('../db');
  const dir = mkdtempSync(join(tmpdir(), 'r3con-schema-'));
  let db;

  try {
    db = createDatabase(join(dir, 'app.db'));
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

  } finally {
    if (db) {
      db.close();
    }

    rmSync(dir, { recursive: true, force: true });
  }
});

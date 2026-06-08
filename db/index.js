const path = require('path');
const Database = require('better-sqlite3');

const DEFAULT_DB_PATH = path.join(__dirname, '../app.db');

function createDatabase(dbPath = DEFAULT_DB_PATH) {
  const database = new Database(dbPath);

  return {
    exec: (sql) => database.exec(sql),
    prepare: (sql) => database.prepare(sql),
    transaction: (fn) => database.transaction(fn),
    close: () => database.close(),
    raw: database,
  };
}

function initializeSchema(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS HOSTS (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        address TEXT NOT NULL,
        hostname TEXT,
        os TEXT,
        notes TEXT,
        claimer TEXT DEFAULT 'unclaimed'
    )
  `);

  db.exec(`
    CREATE TABLE IF NOT EXISTS SERVICES (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        host_id INTEGER,
        name TEXT NOT NULL,
        port INTEGER NOT NULL,
        protocol TEXT CHECK(protocol IN ('tcp', 'udp')) NOT NULL,
        version TEXT,
        FOREIGN KEY (host_id) REFERENCES HOSTS(id)
    )
  `);

  db.exec(`
    CREATE TABLE IF NOT EXISTS CREDENTIALS (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        host_id INTEGER,
        service TEXT,
        username TEXT,
        password TEXT,
        hash TEXT,
        FOREIGN KEY (host_id) REFERENCES HOSTS(id)
    )
  `);

  addColumnIfMissing(db, 'CREDENTIALS', 'domain', 'TEXT');
  addColumnIfMissing(db, 'CREDENTIALS', 'affected_host', 'TEXT');
  addColumnIfMissing(db, 'CREDENTIALS', 'os', 'TEXT');
  addColumnIfMissing(db, 'CREDENTIALS', 'notes', 'TEXT');
  addColumnIfMissing(db, 'CREDENTIALS', 'created_at', 'DATETIME DEFAULT CURRENT_TIMESTAMP');

  db.exec(`
    CREATE TABLE IF NOT EXISTS FILES (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        filename TEXT NOT NULL,
        original_name TEXT NOT NULL,
        file_path TEXT NOT NULL,
        file_size INTEGER NOT NULL,
        mime_type TEXT,
        tags TEXT,
        description TEXT,
        uploaded_by TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
  `);

  db.exec(`
    CREATE TABLE IF NOT EXISTS TAGS (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        tag TEXT NOT NULL,
        host_id INTEGER,
        FOREIGN KEY (host_id) REFERENCES HOSTS(id)
    )
  `);

  db.exec(`
    CREATE TABLE IF NOT EXISTS SCRIPTS (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        host_id INTEGER,
        name TEXT NOT NULL,
        output TEXT NOT NULL,
        FOREIGN KEY (host_id) REFERENCES HOSTS(id)
    )
  `);
}

function addColumnIfMissing(db, tableName, columnName, definition) {
  const columns = db.prepare(`PRAGMA table_info(${tableName})`).all();
  const hasColumn = columns.some((column) => column.name === columnName);

  if (!hasColumn) {
    db.exec(`ALTER TABLE ${tableName} ADD COLUMN ${columnName} ${definition}`);
  }
}

const db = createDatabase();
initializeSchema(db);

module.exports = {
  createDatabase,
  initializeSchema,
  db,
};

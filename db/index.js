const { createDatabase, initializeSchema } = require('./adapter');

let db;

function getDatabase() {
  if (!db) {
    db = createDatabase();
    initializeSchema(db);
  }

  return db;
}

module.exports = {
  createDatabase,
  initializeSchema,
  getDatabase,
  get db() {
    return getDatabase();
  },
};

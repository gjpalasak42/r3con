const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const express = require('express');
const zipFactory = require('node-zip');

function installTemporaryDatabase(db) {
  const dbModulePath = require.resolve('../db');
  const originalDbModule = require.cache[dbModulePath];

  require.cache[dbModulePath] = {
    id: dbModulePath,
    filename: dbModulePath,
    loaded: true,
    exports: { db },
  };

  return function restoreTemporaryDatabase() {
    delete require.cache[dbModulePath];
    if (originalDbModule) {
      require.cache[dbModulePath] = originalDbModule;
    }
  };
}

function createZipBase64(filename, content) {
  const zip = zipFactory();
  zip.file(filename, content);
  const zipData = zip.generate({ base64: false, compression: 'DEFLATE' });
  return Buffer.from(zipData, 'binary').toString('base64');
}

async function withServer(app, callback) {
  const server = http.createServer(app);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));

  try {
    const { port } = server.address();
    await callback(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
}

async function postNmapUpload(baseUrl, nmapScan) {
  return fetch(`${baseUrl}/nmap_upload`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ nmap_scan: nmapScan })
  });
}

async function withNmapUploadApp(callback) {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'r3con-upload-test-'));

  const { createDatabase, initializeSchema } = require('../db');
  const db = createDatabase(path.join(tmpRoot, 'app.db'));
  initializeSchema(db);

  const nmapDir = path.join(__dirname, '..', 'public', 'nmap');
  const existingNmapFiles = new Set(fs.readdirSync(nmapDir));
  const restoreTemporaryDatabase = installTemporaryDatabase(db);
  const previousTmpdir = process.env.TMPDIR;
  process.env.TMPDIR = tmpRoot;

  const routePath = require.resolve('../routes/index');
  delete require.cache[routePath];

  let router;
  try {
    router = require('../routes/index');
  } finally {
    restoreTemporaryDatabase();
  }

  const app = express();
  app.use(express.json({ limit: '5mb' }));
  app.use('/', router);

  try {
    await withServer(app, baseUrl => callback({ baseUrl, db, tmpRoot }));
  } finally {
    process.env.TMPDIR = previousTmpdir;
    delete require.cache[routePath];
    for (const file of fs.readdirSync(nmapDir)) {
      if (!existingNmapFiles.has(file)) {
        fs.rmSync(path.join(nmapDir, file), { force: true });
      }
    }
    db.close();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

test('ZIP nmap upload does not empty the configured temp directory', async () => {
  await withNmapUploadApp(async ({ baseUrl, tmpRoot }) => {
    const sentinelPath = path.join(tmpRoot, 'sentinel.txt');
    fs.writeFileSync(sentinelPath, 'keep me');

    const nmapXml = '<nmaprun><host><address addr="10.0.0.1"/></host></nmaprun>';
    const nmapScan = createZipBase64('scan.xml', nmapXml);
    const response = await postNmapUpload(baseUrl, nmapScan);

    assert.equal(response.status, 200, await response.text());
    assert.equal(fs.readFileSync(sentinelPath, 'utf8'), 'keep me');
  });
});

test('ZIP nmap upload imports XML files from nested directories', async () => {
  await withNmapUploadApp(async ({ baseUrl, db }) => {
    const nmapXml = '<nmaprun><host><address addr="10.0.0.2"/></host></nmaprun>';
    const nmapScan = createZipBase64('nested/scans/scan.xml', nmapXml);
    const response = await postNmapUpload(baseUrl, nmapScan);

    assert.equal(response.status, 200, await response.text());
    assert.equal(db.prepare('SELECT address FROM HOSTS WHERE address = ?').get('10.0.0.2').address, '10.0.0.2');
  });
});

test('ZIP nmap upload rejects entries outside the extraction directory', async () => {
  await withNmapUploadApp(async ({ baseUrl, tmpRoot }) => {
    const sentinelPath = path.join(tmpRoot, 'sentinel.txt');
    fs.writeFileSync(sentinelPath, 'keep me');

    const nmapXml = '<nmaprun><host><address addr="10.0.0.3"/></host></nmaprun>';
    const nmapScan = createZipBase64('../escape.xml', nmapXml);
    const response = await postNmapUpload(baseUrl, nmapScan);

    assert.equal(response.status, 400, await response.text());
    assert.equal(fs.readFileSync(sentinelPath, 'utf8'), 'keep me');
  });
});

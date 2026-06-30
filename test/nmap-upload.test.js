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

function bufferToBase64(buffer) {
  return Buffer.from(buffer).toString('base64');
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

async function postNmapUpload(baseUrl, nmapScan, options = {}) {
  return fetch(`${baseUrl}/nmap_upload`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ nmap_scan: nmapScan }),
    signal: options.signal,
  });
}

async function withNmapUploadApp(callback, options = {}) {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'r3con-upload-test-'));

  const { createDatabase, initializeSchema } = require('../db');
  const db = createDatabase(path.join(tmpRoot, 'app.db'));
  initializeSchema(db);

  const nmapDir = path.join(__dirname, '..', 'public', 'nmap');
  const existingNmapFiles = new Set(fs.readdirSync(nmapDir));
  const restoreTemporaryDatabase = installTemporaryDatabase(db);
  const previousTmpdir = process.env.TMPDIR;
  process.env.TMPDIR = tmpRoot;
  const envKeys = Object.keys(options.env || {});
  const previousEnv = new Map(envKeys.map(key => [key, process.env[key]]));
  for (const [key, value] of Object.entries(options.env || {})) {
    process.env[key] = value;
  }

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
    for (const key of envKeys) {
      const previousValue = previousEnv.get(key);
      if (previousValue === undefined) {
        delete process.env[key];
      } else {
        process.env[key] = previousValue;
      }
    }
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

async function withSuppressedConsoleError(callback) {
  const originalConsoleError = console.error;
  console.error = () => {};

  try {
    await callback();
  } finally {
    console.error = originalConsoleError;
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

test('nmap upload rejects unrecognized file signatures', async () => {
  await withNmapUploadApp(async ({ baseUrl }) => {
    const response = await postNmapUpload(baseUrl, bufferToBase64(Buffer.from('not xml or zip')));
    const body = await response.json();

    assert.equal(response.status, 400);
    assert.equal(body.error, 'Unsupported nmap upload type');
  });
});

test('nmap upload rejects unsupported detected MIME types', async () => {
  await withNmapUploadApp(async ({ baseUrl }) => {
    const pngHeader = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0]);
    const response = await postNmapUpload(baseUrl, bufferToBase64(pngHeader), {
      signal: AbortSignal.timeout(1000),
    });
    const body = await response.json();

    assert.equal(response.status, 400);
    assert.equal(body.error, 'Unsupported nmap upload type: image/png');
  });
});

test('ZIP nmap upload reports malformed XML errors', async () => {
  await withSuppressedConsoleError(async () => {
    await withNmapUploadApp(async ({ baseUrl }) => {
      const nmapScan = createZipBase64('scan.xml', '<nmaprun>');
      const response = await postNmapUpload(baseUrl, nmapScan);
      const body = await response.json();

      assert.equal(response.status, 500);
      assert.match(body.error, /Unclosed root tag/);
    });
  });
});

test('ZIP nmap upload rejects oversized uncompressed content', async () => {
  await withNmapUploadApp(async ({ baseUrl }) => {
    const nmapScan = createZipBase64('scan.xml', '<nmaprun></nmaprun>');
    const response = await postNmapUpload(baseUrl, nmapScan);
    const body = await response.json();

    assert.equal(response.status, 413);
    assert.equal(body.error, 'ZIP upload exceeds maximum uncompressed size');
  }, {
    env: { NMAP_ZIP_MAX_UNCOMPRESSED_BYTES: '8' },
  });
});

var express = require('express');
var fs = require('fs');
var os = require('os');
var path = require('path');
var process = require('process');
var { pipeline } = require('stream/promises');
var { promisify } = require('util');
var db = require('../db').db;
var router = express.Router();
var xml2js = require('xml2js');
var archiver = require('archiver');
var detect = require('detect-file-type');
var yauzl = require("yauzl");
var detectFileType = promisify(detect.fromBuffer);
var MAX_ZIP_ENTRIES = getPositiveIntegerEnv('NMAP_ZIP_MAX_ENTRIES', 1000);
var MAX_ZIP_UNCOMPRESSED_BYTES = getPositiveIntegerEnv('NMAP_ZIP_MAX_UNCOMPRESSED_BYTES', 100 * 1024 * 1024);

  // CREATE TABLE IF NOT EXISTS SERVICES (
  //     id INTEGER PRIMARY KEY AUTOINCREMENT,
  //     host_id INTEGER,
  //     name TEXT NOT NULL,
  //     port INTEGER NOT NULL,
  //     protocol TEXT CHECK(protocol IN ('tcp', 'udp')) NOT NULL,
  //     version TEXT,
  //     FOREIGN KEY (host_id) REFERENCES HOSTS(id)
  // )


  // CREATE TABLE IF NOT EXISTS HOSTS (
  //     id INTEGER PRIMARY KEY AUTOINCREMENT,
  //     address TEXT NOT NULL,
  //     hostname TEXT,
  //     os TEXT,
  //     notes TEXT,
  //     claimer TEXT DEFAULT 'unclaimed'
  // )


  // CREATE TABLE IF NOT EXISTS CREDENTIALS (
  //     id INTEGER PRIMARY KEY AUTOINCREMENT,
  //     host_id INTEGER,
  //     service TEXT,
  //     username TEXT,
  //     password TEXT,
  //     hash TEXT,
  //     FOREIGN KEY (host_id) REFERENCES HOSTS(id)
  // )


  // CREATE TABLE IF NOT EXISTS TAGS (
  //     id INTEGER PRIMARY KEY AUTOINCREMENT,
  //     tag TEXT NOT NULL,
  //     host_id INTEGER,
  //     FOREIGN KEY (host_id) REFERENCES HOSTS(id)
  // )

  // CREATE TABLE IF NOT EXISTS SCRIPTS (
  //     id INTEGER PRIMARY KEY AUTOINCREMENT,
  //     host_id INTEGER,
  //     name TEXT NOT NULL,
  //     output TEXT NOT NULL,
  //     FOREIGN KEY (host_id) REFERENCES HOSTS(id)
  // )

function findXMLFiles(folderPath) {
  const files = fs.readdirSync(folderPath);
  const xmlFiles = [];

  files.forEach(file => {
    const filePath = path.join(folderPath, file);
    const stat = fs.statSync(filePath);

    if (stat.isDirectory()) {
      xmlFiles.push(...findXMLFiles(filePath));
    } else if (file.endsWith('.xml')) {
      const fileContent = fs.readFileSync(filePath, 'utf8');
      if (fileContent.includes('<nmaprun')) {
        xmlFiles.push(filePath);
      }
    }
  });

  return xmlFiles;
}

function makeHttpError(status, message) {
  const error = new Error(message);
  error.status = status;
  return error;
}

function getPositiveIntegerEnv(name, fallback) {
  const value = process.env[name];
  if (value === undefined) {
    return fallback;
  }

  const parsed = Number.parseInt(value, 10);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    return fallback;
  }

  return parsed;
}

function formatErrorMessage(error) {
  if (error instanceof Error && error.message) {
    return error.message;
  }

  if (typeof error === 'string') {
    return error;
  }

  return String(error);
}

function isUnsafeZipNameError(error) {
  // Yauzl rejects traversal names before yielding an entry, so map those to 400.
  return error && typeof error.message === 'string' && (
    error.message.startsWith('invalid characters in fileName:') ||
    error.message.startsWith('absolute path:') ||
    error.message.startsWith('invalid relative path:')
  );
}

function getSafeZipOutputPath(extractDir, entryName) {
  const outputPath = path.resolve(extractDir, entryName);
  const safeRoot = path.resolve(extractDir) + path.sep;

  if (!outputPath.startsWith(safeRoot)) {
    throw makeHttpError(400, 'ZIP entry path escapes extraction directory');
  }

  return outputPath;
}

function validateZipEntryLimits(entry, totals) {
  totals.entries += 1;
  if (totals.entries > MAX_ZIP_ENTRIES) {
    throw makeHttpError(413, 'ZIP upload contains too many entries');
  }

  totals.uncompressedBytes += entry.uncompressedSize || 0;
  if (totals.uncompressedBytes > MAX_ZIP_UNCOMPRESSED_BYTES) {
    throw makeHttpError(413, 'ZIP upload exceeds maximum uncompressed size');
  }
}

async function extractZipXmlFiles(zipBuffer) {
  const extractDir = fs.mkdtempSync(path.join(os.tmpdir(), 'r3con-nmap-'));
  const zipPath = path.join(extractDir, 'nmap_scan.zip');

  try {
    fs.writeFileSync(zipPath, zipBuffer);
    const zipfile = await yauzl.openPromise(zipPath, { autoClose: false });

    try {
      const extractedFiles = [];
      const totals = { entries: 0, uncompressedBytes: 0 };

      if (zipfile.entryCount > MAX_ZIP_ENTRIES) {
        throw makeHttpError(413, 'ZIP upload contains too many entries');
      }

      // Stream each ZIP entry into an app-owned temp directory before importing XML.
      for await (const entry of zipfile.eachEntry()) {
        validateZipEntryLimits(entry, totals);
        const outputFile = getSafeZipOutputPath(extractDir, entry.fileName);

        if (/\/$/.test(entry.fileName)) {
          fs.mkdirSync(outputFile, { recursive: true });
          continue;
        }

        fs.mkdirSync(path.dirname(outputFile), { recursive: true });
        const readStream = await zipfile.openReadStreamPromise(entry);
        await pipeline(readStream, fs.createWriteStream(outputFile));
        extractedFiles.push(outputFile);
      }

      return {
        extractDir,
        xmlFiles: extractedFiles.filter(file => file.endsWith('.xml')),
      };
    } finally {
      zipfile.close();
    }
  } catch (error) {
    fs.rmSync(extractDir, { recursive: true, force: true });

    if (isUnsafeZipNameError(error)) {
      throw makeHttpError(400, error.message);
    }

    throw error;
  }
}

function importXMLToDatabase(xmlString) {
  const parser = new xml2js.Parser();
  parser.parseString(xmlString, function (err, result) {
    if (err) {
      throw err;
    }

    const hosts = result.nmaprun.host;
    for (const host of hosts) {
      const address = host.address[0].$.addr;
      // Extract hostname (if present)
      let hostname = null;
      if (host.hostnames && host.hostnames[0] && host.hostnames[0].hostname && host.hostnames[0].hostname[0] && host.hostnames[0].hostname[0].$.name) {
        hostname = host.hostnames[0].hostname[0].$.name;
      }
      // Extract OS (if present)
      let os = null;
      if (host.os && host.os[0] && host.os[0].osmatch && host.os[0].osmatch[0] && host.os[0].osmatch[0].$.name) {
        os = host.os[0].osmatch[0].$.name;
      } else {
        // Try to get OS from service ostype (e.g., SSH, etc.)
        if (host.ports && host.ports[0] && host.ports[0].port) {
          for (const portObj of host.ports[0].port) {
            if (portObj.service && portObj.service[0] && portObj.service[0].$.ostype) {
              os = portObj.service[0].$.ostype;
              break;
            }
          }
        }
      }
      const existingHost = db.prepare('SELECT * FROM HOSTS WHERE address = ?').get(address);
      if (!existingHost) {
        db.prepare('INSERT INTO HOSTS (address, hostname, os) VALUES (?, ?, ?)').run(address, hostname, os);
        console.log(`Inserted host ${address} (hostname: ${hostname}, os: ${os})`);
      } else {
        // Update hostname and os if new info is available
        let updateNeeded = false;
        let updateFields = [];
        let updateValues = [];
        if (hostname && (!existingHost.hostname || existingHost.hostname !== hostname)) {
          updateFields.push('hostname = ?');
          updateValues.push(hostname);
          updateNeeded = true;
        }
        if (os && (!existingHost.os || existingHost.os !== os)) {
          updateFields.push('os = ?');
          updateValues.push(os);
          updateNeeded = true;
        }
        if (updateNeeded) {
          updateValues.push(address);
          db.prepare(`UPDATE HOSTS SET ${updateFields.join(', ')} WHERE address = ?`).run(...updateValues);
          console.log(`Updated host ${address} (hostname: ${hostname}, os: ${os})`);
        }
      }

      // Get services for the host
      const services = host.ports && host.ports[0] && host.ports[0].port ? host.ports[0].port : [];
      // ...existing code...
      for (const service of services) {
        const port = service.$.portid;
        const protocol = service.$.protocol;
        const open = service.state[0].$.state == 'open';
        if (!open) {
          // Skip closed ports
          continue;
        }

        // Get service name if it exists
        let name = 'unknown';
        if (service.service && service.service[0].$ && service.service[0].$.name) {
          name = service.service[0].$.name;
        }
        
        // Get service version if it exists
        let version = '';
        if (service.service && service.service[0].$ && service.service[0].$.product) {
          version = `${service.service[0].$.product}`;
        }
        if (service.service && service.service[0].$ && service.service[0].$.version) {
          version += ` (${service.service[0].$.version})`;
        }

        // Get script results if they exist
        let scripts = [];
        if (service.script) {
          for (const script of service.script) {
            scripts.push({ id: script.$.id, output: script.$.output });
          }
        }
        if (scripts.length > 0) {
          for (const script of scripts) {
            const existingScript = db.prepare('SELECT * FROM SCRIPTS WHERE host_id = (SELECT id FROM HOSTS WHERE address = ?) AND name = ?').get(address, script.id);
            if (!existingScript) {
              db.prepare('INSERT INTO SCRIPTS (host_id, name, output) VALUES ((SELECT id FROM HOSTS WHERE address = ?), ?, ?)').run(address, script.id, script.output);
              console.log(`Inserted script ${script.id}`);
            } else {
              db.prepare('UPDATE SCRIPTS SET output = ? WHERE host_id = (SELECT id FROM HOSTS WHERE address = ?) AND name = ?').run(script.output, address, script.id);
              console.log(`Updated script ${script.id}`);
            }
          }
        }

        // If service doesn't exist, insert it
        // If service exists, update it only if version is not empty
        const existingService = db.prepare('SELECT * FROM SERVICES WHERE host_id = (SELECT id FROM HOSTS WHERE address = ?) AND port = ? AND protocol = ?').get(address, port, protocol);
        if (!existingService) {
          db.prepare('INSERT INTO SERVICES (host_id, name, port, protocol, version) VALUES ((SELECT id FROM HOSTS WHERE address = ?), ?, ?, ?, ?)').run(address, name, port, protocol, version);
          console.log(`Inserted service ${name}:${port}/${protocol}`);
        } else if (version != '') {
          db.prepare('UPDATE SERVICES SET name = ?, version = ? WHERE host_id = (SELECT id FROM HOSTS WHERE address = ?) AND port = ? AND protocol = ?').run(name, version, address, port, protocol);
          console.log(`Updated service ${name}:${port}/${protocol}`);
        }
      }
    }
  });
}

router.get('/', function(req, res, next) {
  return res.render('index');
});

router.post('/nmap_upload', async function(req, res, next) {
  if (!req.body.nmap_scan) {
    return res.status(400).json({ error: 'No nmap file uploaded' });
  }

  const nmapScan = req.body.nmap_scan;
  const nmapScanBuffer = Buffer.from(nmapScan, 'base64');
  const nmapScanContent = nmapScanBuffer.toString('ascii').trim();
  const currCount = fs.readdirSync(path.join(__dirname, '../public/nmap')).length;

  try {
    const result = await detectFileType(nmapScanBuffer);
    if (!result || !result.mime) {
      throw makeHttpError(400, 'Unsupported nmap upload type');
    }

    switch (result.mime) {
      case 'application/xml':
        // Handling XML files
        const nmapScans = nmapScanContent.split('</nmaprun>');
        nmapScans.pop();
        console.log(`Found ${nmapScans.length} nmap scans`);

        for (let i = 0; i < nmapScans.length; i++) {
          nmapScans[i] = nmapScans[i].trim();
          nmapScans[i] += '</nmaprun>';
          try {
            importXMLToDatabase(nmapScans[i]);
          } catch (error) {
            console.error('Error importing XML to database:', error);
            return res.status(500).json({ error: formatErrorMessage(error) });
          }
          console.log(`Writing nmap scan to public/nmap/nmap_${currCount + i}.xml`);
          const filename = path.join(__dirname, `../public/nmap/nmap_${currCount + i}.xml`);
          fs.writeFileSync(filename, nmapScans[i]);
        }
        res.json({ success: true, message: `Imported ${nmapScans.length} nmap scans` });
        break;

      case 'application/zip':
        console.log('Extracting zip file');
        let extractedZip;

        try {
          extractedZip = await extractZipXmlFiles(nmapScanBuffer);
          console.log(`Found ${extractedZip.xmlFiles.length} XML files`);

          for (let i = 0; i < extractedZip.xmlFiles.length; i++) {
            try {
              const xmlContent = fs.readFileSync(extractedZip.xmlFiles[i], 'utf8');
              importXMLToDatabase(xmlContent);
            } catch (error) {
              console.error('Error importing XML to database:', error);
              return res.status(500).json({ error: formatErrorMessage(error) });
            }
            console.log(`Writing nmap scan to public/nmap/nmap_${currCount + i}.xml`);
            const filename = path.join(__dirname, `../public/nmap/nmap_${currCount + i}.xml`);
            fs.copyFileSync(extractedZip.xmlFiles[i], filename);
          }

          res.json({ success: true, message: `Extracted ${extractedZip.xmlFiles.length} nmap scans` });
        } finally {
          if (extractedZip) {
            fs.rmSync(extractedZip.extractDir, { recursive: true, force: true });
          }
        }
        break;

      default:
        throw makeHttpError(400, `Unsupported nmap upload type: ${result.mime}`);
    }
  } catch (error) {
    if (!error.status || error.status >= 500) {
      console.error(error);
    }
    return res.status(error.status || 500).json({ error: formatErrorMessage(error) });
  }
});

router.get('/nmap_count', function(req, res, next) {
  const currCount = fs.readdirSync(path.join(__dirname, '../public/nmap')).length;
  return res.json({ count: currCount });
});

router.get('/nmap_scan/:id', function(req, res, next) {
  const id = req.params.id;
  const filename = path.join(__dirname, `../public/nmap/nmap_${id}.xml`);
  if (!fs.existsSync(filename)) {
    return res.status(404).json({ error: 'File not found' });
  }

  const nmapScanXml = fs.readFileSync(filename, 'utf8');
  return res.json({ nmap_scan: Buffer.from(nmapScanXml).toString('base64') });
});

router.get('/export_db', function(req, res, next) {
  const appFolder = path.join(__dirname, '..');
  const exportFolder = path.join(process.env.TMPDIR, 'r3con_export');

  try {
    if (fs.existsSync(exportFolder)) {
      fs.rmSync(exportFolder, { recursive: true, force: true });
    }

    fs.mkdirSync(exportFolder);
    fs.cpSync(appFolder, exportFolder, { recursive: true });
    fs.rmSync(path.join(exportFolder, 'export'), { recursive: true, force: true });

    res.attachment('r3con_export.zip');
    res.setHeader('Content-Type', 'application/zip');

    const archive = archiver('zip', {
      zlib: { level: 9 }
    });

    archive.pipe(res);
    archive.directory(exportFolder, false);
    archive.finalize();

    // Clean up the export folder after the response has been sent
    res.on('finish', () => {
      fs.rmSync(exportFolder, { recursive: true, force: true });
    });

  } catch (error) {
    console.error('Error during export:', error);
    return res.status(500).json({ error: error });
  }

});

module.exports = router;

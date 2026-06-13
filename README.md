# r3con - Reconnaissance Data Management Platform

A web-based reconnaissance and penetration testing data management platform designed to organize, track, and manage information gathered during security assessments and CTF competitions.

## Overview

**r3con** is a comprehensive web application built with Node.js and Express that helps security professionals and CTF teams manage reconnaissance data efficiently. It provides a centralized platform to:

- Import and parse Nmap scan results
- Track discovered hosts and their services
- Manage credentials (usernames, passwords, hashes)
- Organize files and artifacts
- Collaborate with team members through host claiming
- Tag and categorize findings

## Architecture

### Technology Stack

- **Backend**: Node.js with Express.js
- **Database**: SQLite via Node.js `node:sqlite`
- **Template Engine**: Pug
- **File Upload**: Multer
- **XML Parsing**: xml2js (for Nmap results)
- **Archive Handling**: Archiver, Yauzl

### Database Schema

The application uses SQLite with the following main tables:

#### HOSTS

Stores discovered network hosts

- `id` - Primary key
- `address` - IP address
- `hostname` - DNS hostname
- `os` - Operating system
- `notes` - Additional notes
- `claimer` - Team member who claimed the host

#### SERVICES

Stores services/ports discovered on hosts

- `id` - Primary key
- `host_id` - Foreign key to HOSTS
- `name` - Service name (e.g., ssh, http)
- `port` - Port number
- `protocol` - tcp or udp
- `version` - Service version information

#### CREDENTIALS

Stores discovered credentials

- `id` - Primary key
- `host_id` - Foreign key to HOSTS (optional)
- `service` - Associated service
- `username` - Username
- `password` - Password
- `hash` - Password hash
- `domain` - Domain name
- `affected_host` - Host where credential works
- `os` - Operating system
- `notes` - Additional notes
- `created_at` - Timestamp

#### TAGS

Flexible tagging system for hosts

- `id` - Primary key
- `tag` - Tag name (e.g., 'owned', 'compromised', 'pwned')
- `host_id` - Foreign key to HOSTS

#### SCRIPTS

Stores Nmap script outputs

- `id` - Primary key
- `host_id` - Foreign key to HOSTS
- `name` - Script name
- `output` - Script output

#### FILES

File management system

- `id` - Primary key
- `filename` - Stored filename
- `original_name` - Original filename
- `file_path` - Path on disk
- `file_size` - Size in bytes
- `mime_type` - MIME type
- `tags` - Comma-separated tags
- `description` - File description
- `uploaded_by` - Uploader name
- `created_at` - Upload timestamp

## Getting Started

### Prerequisites

- Node.js 24 LTS
- npm (comes with Node.js)
- nvm (optional, for reading the included `.nvmrc`)

### Installation

1. Clone or download the repository:

```bash
cd r3con
```

2. Install dependencies:

```bash
nvm use # optional when you manage Node.js with nvm
npm install
```

3. Start the application:

```bash
npm start
```

4. Access the web interface:

```
http://localhost:3000
```

### Docker

Build and start the application with Docker Compose:

```bash
docker compose up --build
```

Then open:

```
http://localhost:3000
```

The Compose setup persists SQLite data, imported Nmap scans, and uploaded files in named Docker volumes.

To run the image without Compose:

```bash
docker build -t r3con .
docker run --rm -p 3000:3000 \
  -v r3con-data:/app/data \
  -v r3con-nmap:/app/public/nmap \
  -v r3con-files:/app/public/files \
  r3con
```

## Features & Usage

### 1. Nmap Import

**Upload Nmap Scans**

- Navigate to the home page
- Upload Nmap XML files (single or multiple)
- Supports ZIP archives containing multiple XML files
- Automatically parses and imports:
  - Host IP addresses
  - Hostnames
  - Operating systems
  - Open ports and services
  - Service versions
  - Nmap script outputs

**How it works:**

- Files are uploaded as base64-encoded data
- XML files are parsed using xml2js
- ZIP files are extracted and processed
- Data is automatically deduplicated
- Existing hosts are updated with new information

### 2. Host Management

**View Hosts** (`/hosts`)

- See all discovered hosts in a table format
- View services, tags, and OS information
- Filter by:
  - Operating system
  - Port number
  - Tags
  - Claimer
  - Subnet (CIDR notation)

**Host Operations:**

- **Claim hosts** - Assign hosts to team members
- **Add tags** - Mark hosts as 'owned', 'compromised', 'pwned', etc.
- **Edit hostname/OS** - Update host information
- **Delete hosts** - Remove individual or all hosts
- **View scripts** - See Nmap script outputs

**Statistics:**

- Total host count
- Owned hosts
- Compromised hosts
- Pwned hosts

### 3. Credentials Management

**View Credentials** (`/credentials`)

- Comprehensive credential tracking
- Supports multiple credential types:
  - **Username only**
  - **Password only**
  - **Username:Password combos**
  - **Hashes** (with automatic type detection)
  - **SAM dumps** (Windows)

**Hash Type Detection:**
Automatically identifies:

- NTLM
- LM
- MD5
- SHA1, SHA256
- bcrypt
- MD5crypt, SHA256crypt, SHA512crypt
- DES
- LM:NTLM combinations

**Features:**

- Search across all fields
- Filter by service, domain, OS, affected host
- Sort by any column
- Add metadata (domain, affected host, OS, notes)
- Bulk import support
- SAM dump parsing

### 4. File Management

**Upload Files** (`/files`)

- Upload any file type (100MB limit)
- Add tags for organization
- Add descriptions
- Track uploader name
- Automatic file size formatting

**File Operations:**

- Search files by name, tags, or description
- Filter by tags
- Download files via web interface
- Get curl download URLs
- Delete files (removes from disk and database)

### 5. Notes

**Quick Notes** (`/notes`)

- Simple note-taking interface
- Useful for tracking findings, ideas, or to-dos

### 6. Export/Backup

**Database Export**

- Export entire application state
- Downloads as ZIP file containing:
  - SQLite database
  - All uploaded files
  - Nmap XML files
  - Application code
- Perfect for:
  - Backups
  - Sharing with team
  - Post-engagement archival

## API Endpoints

### Hosts

- `GET /hosts` - List all hosts (with filters)
- `GET /hosts/:id` - Get specific host details
- `POST /hosts/:id/hostname` - Update hostname
- `POST /hosts/:id/os` - Update OS
- `POST /hosts/:id/claim` - Claim a host
- `POST /hosts/:id/tag` - Add tag to host
- `DELETE /hosts/:id/tag` - Remove tag from host
- `DELETE /hosts/:id` - Delete specific host
- `DELETE /hosts` - Delete all hosts

### Credentials

- `GET /credentials` - List all credentials (with filters)
- `POST /credentials` - Add new credential
- `PUT /credentials/:id` - Update credential
- `DELETE /credentials/:id` - Delete credential

### Files

- `GET /files` - List all files (with filters)
- `POST /files` - Upload new file
- `GET /files/download/:id` - Download file
- `DELETE /files/:id` - Delete file

### Nmap

- `POST /nmap_upload` - Upload Nmap scan (XML or ZIP)
- `GET /nmap_count` - Get count of stored scans
- `GET /nmap_scan/:id` - Retrieve specific scan

### Export

- `GET /export_db` - Export entire database as ZIP

## Directory Structure

```
r3con/
├── app.js                 # Main application file
├── package.json           # Dependencies
├── bin/
│   └── www               # Server startup script
├── routes/
│   ├── index.js          # Home & Nmap routes
│   ├── hosts.js          # Host management
│   ├── credentials.js    # Credential management
│   ├── files.js          # File management
│   └── notes.js          # Notes
├── views/                # Pug templates
│   ├── layout.pug
│   ├── navbar.pug
│   ├── index.pug
│   ├── hosts.pug
│   ├── credentials.pug
│   └── files.pug
├── public/               # Static files
│   ├── nmap/            # Stored Nmap XML files
│   └── files/           # Uploaded files
└── app.db               # SQLite database (created on first run)
```

## Use Cases

### CTF Competitions

- Import network scans quickly
- Track which hosts each team member is working on
- Share discovered credentials across the team
- Tag hosts by status (owned, compromised, etc.)
- Export everything at the end for reporting

### Penetration Testing

- Organize reconnaissance data
- Track service versions for vulnerability research
- Manage discovered credentials
- Store proof-of-concept files
- Generate comprehensive reports

### Red Team Operations

- Centralize team findings
- Track compromised systems
- Manage credential reuse
- Document attack paths
- Collaborate in real-time

## Security Considerations

**⚠️ Important Security Notes:**

1. **No Authentication** - This application has NO built-in authentication. It's designed for:

   - Local use only
   - Trusted network environments
   - CTF competitions with isolated networks

2. **Do NOT expose to the internet** without adding:

   - Authentication (username/password)
   - HTTPS/TLS encryption
   - Access controls
   - Input validation hardening

3. **Sensitive Data** - The database contains:

   - IP addresses
   - Credentials (plaintext passwords)
   - Password hashes
   - Network topology information

4. **Recommended Deployment:**
   - Run on localhost only
   - Use VPN for remote access
   - Deploy in isolated lab environments
   - Add reverse proxy with authentication (nginx, Apache)

## Configuration

### Port Configuration

Default port is 3000. To change, edit `bin/www`:

```javascript
var port = normalizePort(process.env.PORT || "3000");
```

### File Upload Limits

Default is 100MB. To change, edit routes/files.js:

```javascript
limits: {
  fileSize: 100 * 1024 * 1024; // 100MB
}
```

### Temporary Directory

Automatically configured based on OS:

- Windows: `C:\Windows\Temp`
- Linux/Mac: `/tmp`

## Troubleshooting

### Database Issues

- Database file: `app.db` in root directory
- Automatic table creation on startup
- Automatic schema migrations for CREDENTIALS table

### File Upload Issues

- Check `public/files` directory exists
- Verify disk space
- Check file size limits

### Nmap Import Issues

- Ensure XML files contain `<nmaprun>` tag
- Check XML is well-formed
- Verify ZIP files aren't corrupted

## Development

### Adding New Features

1. Create route in `routes/` directory
2. Add database tables in `db/adapter.js`
3. Create Pug template in `views/`
4. Register route in `app.js`

### Database Migrations

The app includes automatic migration support for the CREDENTIALS table. Add similar logic in `db/adapter.js` for new columns.

## License

This project is to be for educational/competition use **ONLY**.

## Contributing

This tool is designed for CTF/pentesting scenarios. Contributions welcome for:

- Additional Nmap script parsing
- Better credential management
- Enhanced filtering/search
- Export formats (CSV, JSON)
- Authentication mechanisms

## Tips & Tricks

1. **Bulk Credential Import** - Use the bulk import feature for large credential dumps
2. **Subnet Filtering** - Use CIDR notation (e.g., `192.168.1.0/24`) to filter hosts
3. **Tag Strategy** - Use consistent tags like:
   - `owned` - Full system access
   - `compromised` - Partial access
   - `pwned` - Root/admin access
   - `interesting` - Worth investigating
4. **Export Regularly** - Use the export feature to backup your work
5. **Nmap Integration** - Save Nmap scans with `-oX` flag for easy import

## Support

For issues or questions, refer to the source code comments or create an issue in the repository.

---

**Built for security professionals, by security professionals. Happy hacking!**

**Thank you to the previous creator Landon Crabtree and the idea/template from the tool SUGMANATS"**

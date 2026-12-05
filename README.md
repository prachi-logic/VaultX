# VaultX - Zero-Knowledge File Sharing

**Live Demo:** https://vaultx-40tj.onrender.com

## Project Overview
VaultX is a web application for sharing files securely through a link. Files are encrypted in the browser using the Web Crypto API, and the decryption key travels in the part of the link after `#`, which browsers do not send to the server.

## Problem Statement
Files shared through common platforms can often be read by the service that stores them. A leaked or forwarded link may also give unintended people access.

## Solution
- Encrypt the file on the user's device before upload
- Store the encrypted file on the server
- Keep the decryption key in the link fragment
- Add password protection to shared links

## Features
- User sign up and sign in
- File upload with client-side encryption
- Shareable download links
- Password-protected links
- Dashboard and Upload Studio

## Technology Stack
| Layer | Technology |
|---|---|
| Frontend | HTML, CSS, JavaScript |
| Encryption | Web Crypto API |
| Backend | Python, Flask |
| Database | SQLite |
| Deployment | Render |

## Architecture and Workflow
```
Sender's browser                Server (Flask)             Receiver's browser
----------------                --------------             ------------------
Select file
Generate key
Encrypt file     -- upload -->  Store encrypted file
Create link (key after #)
                                Send encrypted file  -->   Open link, enter password
                                                           Read key from link
                                                           Decrypt and download
```

## Installation and Setup
Requirements: Python 3, Git and a modern browser.

```bash
git clone <your-repository-url>
cd VaultX
python -m venv .venv
```

Activate the virtual environment:

```bash
# Windows (PowerShell)
.venv\Scripts\Activate.ps1

# macOS / Linux
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Run Locally
```bash
python app.py
```
Open http://127.0.0.1:5000 in your browser.

## How to Use
1. Sign up or sign in
2. Upload a file and set a password
3. Copy the generated link, including everything after `#`
4. Share the link and the password with the receiver
5. The receiver opens the link, enters the password and downloads the file

## Limitations
- Anyone who has both the full link and the password can access the file
- On Render's free plan, the app sleeps when idle, and uploaded files and SQLite data can be lost on restart or redeploy

## Future Scope
- Persistent database and file storage
- Stronger access controls and activity logs

## Author
Prachi Agrawal

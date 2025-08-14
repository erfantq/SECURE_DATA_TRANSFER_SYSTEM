# SafeDataTransfer - Secure File Transfer System

A secure, client-server file transfer system with RSA-based authentication, digital signatures, and encrypted communications.

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Architecture](#architecture)
- [Security Features](#security-features)
- [Installation](#installation)
- [Configuration](#configuration)
- [Usage](#usage)
- [API Reference](#api-reference)
- [File Structure](#file-structure)
- [Security Considerations](#security-considerations)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)

## Overview

SECURE_DATA_TRANSFER_SYSTEM is a secure file transfer system that provides:
- **Secure user authentication** with RSA key pairs
- **Encrypted file uploads/downloads** with digital signatures
- **Role-based access control** (guest, maintainer, admin)
- **Secure session management** with RSA-encrypted session keys
- **File integrity verification** using cryptographic signatures

The system is designed for environments where file security and user authentication are critical, such as corporate file sharing, secure document exchange, or educational institutions.

## Features

### Core Functionality
- User registration and authentication
- Secure file upload/download with signature verification
- File listing and management
- Role-based permissions
- Public key management

### Security Features
- RSA-2048 asymmetric encryption for session key exchange
- Fernet symmetric encryption for file storage and communication
- Digital signatures for file integrity verification
- Encrypted private key storage
- Secure handshake protocol

### User Management
- Three user roles: guest, maintainer, admin
- Guests can download and list files
- Maintainers can upload, download, and manage their own files
- Admins have full system access including role management

## Architecture

### System Components

```
┌─────────────┐    ┌─────────────┐    ┌─────────────┐
│   Client    │    │   Server    │    │  Database   │
│             │◄──►│             │◄──►│             │
│ - RSA Keys  │    │ - Session   │    │ - Users     │
│ - File I/O  │    │   Mgmt      │    │ - Files     │
│ - Signature │    │ - File      │    │ - Metadata  │
│   Verify    │    │   Storage   │    │             │
└─────────────┘    └─────────────┘    └─────────────┘
```

### Communication Flow

1. **Handshake**: Client sends username and public key, server responds with RSA-encrypted session key
2. **Authentication**: All subsequent requests are encrypted with the session key
3. **File Operations**: Files are signed by uploaders and verified by downloaders
4. **Storage**: Files are encrypted at rest using server's encryption key

## Security Features

### Session Key Exchange
- **RSA-OAEP**: Session keys are encrypted using RSA-OAEP with SHA-256
- **Perfect Forward Secrecy**: Each connection gets a unique session key
- **Key Rotation**: New session key for each new connection

### File Security
- **Digital Signatures**: RSA-PKCS1v15 with SHA-256 for file integrity
- **Encryption at Rest**: Files stored encrypted using Fernet
- **Signature Verification**: Both server-side (upload) and client-side (download)

### User Key Management
- **Local Storage**: Private keys stored encrypted on client machines
- **Password Protection**: Private keys encrypted using derived keys from user passwords
- **Public Key Distribution**: Public keys stored on server for signature verification

## Installation

### Prerequisites
- Python 3.10 or higher
- MySQL 5.7 or higher
- pip package manager

### Dependencies
```bash
pip install cryptography mysql-connector-python python-dotenv
```

### Database Setup
```sql
CREATE DATABASE secure_data_transfer_system;
USE secure_data_transfer_system;

CREATE TABLE users (
    username VARCHAR(255) PRIMARY KEY,
    password_hash VARCHAR(64) NOT NULL,
    public_key TEXT NOT NULL,
    role ENUM('guest','maintainer','admin') NOT NULL DEFAULT 'guest'
);

CREATE TABLE files (
    file_id INT AUTO_INCREMENT PRIMARY KEY,
    filename VARCHAR(255) NOT NULL,
    uploader VARCHAR(255) NOT NULL,
    stored_filename VARCHAR(255) NOT NULL
);
```

## Configuration

### Environment Variables
Create a `.env` file in the project root:

```env
SERVER_ENC_KEY=your_fernet_key_here
```

### Generate Server Encryption Key
```bash
python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

### Database Configuration
Update the database connection settings in `.env`:

```env
DB_HOST="localhost"
DB_USER="your_username"
DB_PASSWORD="your_password"
DB_DATABASE="secure_data_transfer_system"
```

## Usage

### Starting the Server
```bash
python3 server.py
```

### Starting the Client
```bash
python3 client.py
```

### Client Commands

#### Main Menu
1. **Register**: Create new user account with RSA key pair
2. **Login**: Authenticate and establish secure connection
3. **Exit**: Close the application

#### User Menu (after login)
1. **Upload File**: Upload file with digital signature
2. **Download File**: Download and verify file signature
3. **List Files**: View available files on server
4. **Delete File**: Remove file (admin or file owner only)
5. **Change Role**: Modify user roles (admin only)
6. **List Public Keys**: View all user public keys
7. **Logout**: Close connection and return to main menu

### Example Session

```
******** Main Menu ********
1. Register
2. Login
3. Exit
Enter your choice: 1

Enter username: alice
Enter password: securepass123
User alice registered successfully

******** Main Menu ********
1. Register
2. Login
3. Exit
Enter your choice: 2

Enter username: alice
Enter password: securepass123
Server response: Login successful.

--- User Menu ---
1. Upload File
2. Download File
3. List Files
4. Delete File
5. Change Role (admin only)
6. List Public Keys
7. Logout
Enter your choice: 1

Enter full path of the file to upload: /home/alice/document.pdf
Server response: File uploaded successfully and signature verified.
```

## API Reference

### Handshake Protocol
```
Client → Server: {"type": "HELLO", "username": "...", "public_key": "..."}
Server → Client: {"type": "SESSION_KEY", "encrypted_key": "..."}
```

### Request Format
All requests after handshake are encrypted with the session key:
```json
{
    "action": "action_name",
    "username": "username",
    "password": "password",
    "additional_fields": "..."
}
```

### Response Format
```json
{
    "status": "ok|error",
    "message": "description",
    "data": "..."
}
```

### Available Actions
- `register`: Create new user account
- `login`: Authenticate user
- `upload_file`: Upload file with signature
- `download_file`: Download file with verification
- `delete_file`: Remove file from server
- `change_role`: Modify user permissions
- `list_files`: Get file listing
- `list_public_keys`: Get user public keys

## File Structure

```
SECURE_DATA_TRANSFER_SYSTEM/
├── client.py              # Client application
├── server.py              # Server application
├── admin.py               # Create a test admin user
├── .env                   # Environment variables
├── private_keys/          # Encrypted user private keys
├── server_files/          # Encrypted file storage
├── upload_files/          # Sample files for testing
└── README.md              # This file
```

## Security Considerations

### Current Implementation
- ✅ RSA-2048 for asymmetric operations
- ✅ Fernet for symmetric encryption
- ✅ SHA-256 for hashing
- ✅ Digital signatures for file integrity
- ✅ Encrypted session key exchange
- ✅ Role-based access control

## Troubleshooting

### Common Issues

#### Connection Errors
```
Error: Connection refused
Solution: Ensure server is running and port 9999 is accessible
```

#### Database Errors
```
Error: MySQL error: Access denied
Solution: Check database credentials and permissions
```

#### Key Loading Errors
```
Error: Failed to load private key
Solution: Verify username/password and key file existence
```

#### Signature Verification Failures
```
Error: File signature verification failed
Solution: Check if file was corrupted or signature is invalid
```

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Acknowledgments

- Cryptography library for cryptographic operations
- MySQL Connector for database connectivity
- Python standard library for core functionality

---

**Note**: This system is designed for educational and development purposes. For production use, additional security measures and thorough testing are recommended.
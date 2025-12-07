# PassGuard

A simple command-line password manager written in C that uses AES-256 encryption to securely store your passwords locally.

This project was created as a learning exercise to dive deeper into low-level programming concepts, cryptography implementation, and systems programming in C.

## Features

- AES-256-CBC encryption for all stored passwords
- PBKDF2 key derivation with 100,000 iterations
- Master password protection with verification system
- Local storage - your data never leaves your machine
- Add new password entries
- List all stored entries
- View individual entry details with decrypted passwords

## Requirements

- GCC compiler
- OpenSSL development libraries

### Installing Dependencies

**Ubuntu/Debian:**
```bash
sudo apt-get install libssl-dev
```

**Fedora/RHEL:**
```bash
sudo dnf install openssl-devel
```

**macOS:**
```bash
brew install openssl
```

## Building

Simply run:
```bash
make
```

This will create the `passguard` executable and necessary directories.

## Usage

Run the application:
```bash
./passguard
```

### First Time Setup

On first launch, you'll be prompted to create a master password. This password is used to encrypt and decrypt all your stored passwords. Don't forget it - there's no recovery option.

### Main Menu

**1. Add password entry**
- Store a new password for a service
- Requires: service name, username/email, and password

**2. List all entries**
- Shows all stored services with their usernames
- Passwords are decrypted but not displayed in the list

**3. View specific entry**
- Display full details including the decrypted password
- Select by entry number from the list

**4. Exit**
- Close the application

## File Structure

```
PassGuard/
├── src/           # Source files
├── include/       # Header files
├── build/         # Compiled object files
├── data/          # Encrypted data storage
│   ├── master.dat # Master password verification
│   └── vault.dat  # Encrypted password entries
├── Makefile
└── README.md
```

## Security Notes

- All passwords are encrypted with AES-256-CBC before storage
- Each password uses a unique initialization vector (IV)
- Master password verification uses encrypted challenge text
- File permissions are set to owner read/write only
- Encryption keys are derived using PBKDF2 with SHA-256

## Make Commands

- `make` - Build the project
- `make clean` - Remove build artifacts
- `make cleanall` - Remove build artifacts and data files
- `make run` - Build and run the application
- `make rebuild` - Clean build from scratch

## Important

This is a local password manager. Your encrypted data is stored in the `data/` directory. Back up this directory if you want to preserve your passwords. The encryption is only as strong as your master password - use a strong one.

## License

This project is provided as-is for educational and personal use.

## Author

Ahmed Yassine Zeraibi  
aceiny.dev@gmail.com

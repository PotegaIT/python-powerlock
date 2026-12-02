# Powerlock

Powerlock encrypts and decrypts files and whole directories with a password. It has a simple graphical interface and a command line tool, and runs on Linux and Windows.

> **Version 3.0 is in development.** It uses a new file format (v3) that is **not compatible** with Powerlock 2.x files for writing, but 2.x files can still be decrypted and converted. See [Migrating from 2.x](#migrating-from-2x).

## Features

- **AES-256-GCM** authenticated encryption in 1 MiB chunks, so large files are streamed and any change to a file is detected.
- **Argon2id** key derivation from your password (memory-hard, resistant to GPU cracking).
- **Directory encryption** with one password prompt for the whole tree, including empty folders.
- **Hidden file names** (optional): names are stored inside the encrypted data, files get random names.
- **Safe writes**: output is created atomically; a wrong password or a damaged file never leaves partial output behind.
- **Migration** of files and directories made by Powerlock 2.x.
- The format is documented in [docs/FORMAT.md](docs/FORMAT.md).

## Installation

### Linux (Debian, Ubuntu)

Download the `.deb` package and install it (this also installs the needed system libraries):

```sh
sudo apt install ./powerlock_3.0.0_all.deb
powerlock --version
```

The graphical interface is started with `powerlock-gui` or from the application menu.

### Windows

Download `Powerlock-3.0.0-setup.exe`, run it and follow the wizard. Start **Powerlock** from the Start menu. The command line tool is installed as `powerlock-cli.exe`.

Releases are published on the [website](https://powerlock.potegait.com) and on GitHub together with a `SHA256SUMS` file for verifying downloads.

### From source

Requires Python 3.9 or newer.

```sh
git clone https://github.com/PotegaIT/python-powerlock.git
cd python-powerlock
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

## Usage

### Graphical interface

Choose *Encrypt* or *Decrypt*, pick the input file or folder and the folder to save to, enter the password and press **Start**. Passwords for new encryption must be at least 12 characters long (there is an option to allow shorter ones).

### Command line

```sh
powerlock encrypt  file.pdf  out/file.pdf.plk      # encrypt a file
powerlock decrypt  out/file.pdf.plk  restored.pdf   # decrypt it
powerlock encrypt  my-folder  my-folder.plk         # encrypt a directory
powerlock decrypt  my-folder.plk  restored-folder   # decrypt a directory
powerlock info     file.pdf.plk                     # show header information
```

Useful options: `--hide-names` (hide original names), `--force` (overwrite an existing file), `--password-stdin` or `--password-file FILE` (non-interactive use), `--allow-weak` (accept a short password). The old 2.x flags `-e`, `-d`, `-et`, `-dt` still work.

Exit codes: `0` success, `1` general error, `2` wrong password or damaged file, `3` wrong usage.

### Migrating from 2.x

```sh
powerlock migrate old/file.enc new/file.plk             # one file
powerlock migrate old-folder new-folder                 # a directory
powerlock migrate old-folder new-folder --legacy-names  # if 2.x file names were encrypted
```

The new files are decrypted again and compared with the source before they are kept. Your originals are never changed or deleted.

## Security notes

- Keep your password safe: **without it the data cannot be recovered.**
- File names and the directory structure are visible unless you use *hide names*. File sizes are always visible.
- Symbolic links inside directories are skipped (and reported), never followed.
- The v3 format specification has not yet had an independent review. Do not rely on it as the only copy of important data.

## Development

```sh
pytest -q            # tests
ruff check src tests # lint
packaging/deb/build.sh        # Debian package (needs dpkg-deb)
packaging\windows\build.ps1   # Windows installer (needs Inno Setup)
```

## License

Apache License 2.0. See [LICENSE](LICENSE).

## Contact

Questions and support: [contact@potegait.com](mailto:contact@potegait.com).
Website: [powerlock.potegait.com](https://powerlock.potegait.com)

**Potega IT** · [potegait.com](https://potegait.com)

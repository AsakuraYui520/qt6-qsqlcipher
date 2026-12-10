# QSQLCipherPlugin

Qt 6 SQL driver plugin that exposes the `QSQLCIPHER` driver backed by the
SQLCipher amalgamation, adding transparent page-level encryption to SQLite
databases.

## Features

- `QSQLCIPHER` driver for `QSqlDatabase`, API-compatible with Qt's `QSQLITE`
- SQLCipher page encryption (AES-256-CBC + HMAC-SHA512, PBKDF2 key derivation)
- Hardware-accelerated AES on x86 (AES-NI) and ARM64 (ARMv8 Crypto
  Extensions) in the bundled backend, with a portable C fallback selected at
  run time
- Two crypto backends: bundled minicrypt (default, no external dependencies)
  or OpenSSL (`-DUSE_OPENSSL=ON`)
- Symbol-prefixed SQLite API (`sqlite3_*` renamed to `sqlcipher3_*`), so the
  plugin can be statically linked next to Qt's own `qsqlite` driver

## Requirements

- Qt 6 with the Core and Sql modules, including private headers
- C++17 compiler
- CMake 3.16+ or qmake
- OpenSSL (optional, only when building with `-DUSE_OPENSSL=ON`)

The SQLCipher sources are bundled under `3rdparty/sqlcipher`.

## Building

### CMake

```bash
cmake -S . -B build -DCMAKE_PREFIX_PATH=/path/to/Qt/6.x/<toolchain>
cmake --build build --config Release
```

The repository also ships `CMakePresets.json`. Add a local
`CMakeUserPresets.json` (git-ignored) pointing `CMAKE_PREFIX_PATH` at your Qt
installation, then:

```bash
cmake --preset ninja-msvc-x64
cmake --build --preset ninja-msvc-x64-release
```

The default crypto backend is the bundled minicrypt implementation. To link
SQLCipher against OpenSSL instead:

```bash
cmake -S . -B build -DCMAKE_PREFIX_PATH=/path/to/Qt -DUSE_OPENSSL=ON
cmake --build build --config Release
```

### qmake

```bash
mkdir build-qmake && cd build-qmake
qmake ../qsqlcipher.pro
mingw32-make        # nmake on MSVC, make on Unix
```

The qmake project always uses the bundled minicrypt backend.

The plugin is written to `plugins/sqldrivers/` (`qsqlcipher.dll`,
`libqsqlcipher.so` or `libqsqlcipher.dylib`).

## Usage

```cpp
QSqlDatabase db = QSqlDatabase::addDatabase("QSQLCIPHER");
db.setDatabaseName("encrypted.db");
db.setPassword("secret");
if (!db.open())
    qWarning() << db.lastError().text();
```

The password is passed to `sqlite3_key()` when the connection opens. An empty
password leaves the database unkeyed, so ordinary SQLite files work as well.

## Upgrading SQLCipher

`3rdparty/sqlcipher/sqlcipher_prefix.h` renames the exported SQLite/SQLCipher
API to avoid clashing with Qt's `qsqlite` plugin. Regenerate it after replacing
the amalgamation:

```bash
python 3rdparty/sqlcipher/prefix_symbols.py
```

Pass `--check` in CI to verify the header is up to date.

## License

GPL-2.0-only. See [LICENSE](LICENSE) and
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

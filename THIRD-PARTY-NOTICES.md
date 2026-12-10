# Third-party notices

This project bundles or derives from the following third-party components.

## SQLCipher

Files: `3rdparty/sqlcipher/sqlite3.c`, `3rdparty/sqlcipher/sqlite3.h`

Copyright (c) 2008-2023 ZETETIC LLC. All rights reserved.

License: BSD 3-Clause. The full text is in [LICENSE.sqlcipher](LICENSE.sqlcipher).

## SQLite

The SQLCipher amalgamation is based on SQLite 3.54.1, which is in the public
domain. The original dedication is kept at the top of `sqlite3.h`.

## Qt SQL driver sources

Files: `src/plugins/qsqlcipher/`

Copyright (C) The Qt Company Ltd.

Each file carries its own SPDX header. The sources are available under the Qt
commercial license, or LGPL-3.0-only, or GPL-2.0-only, or GPL-3.0-only, at your
option. This distribution uses the GPL-2.0-only option.

## minicrypt

Files: `3rdparty/minicrypt/`

A minimal implementation of the subset of the LibTomCrypt API that SQLCipher
uses (AES-256-CBC, SHA-1/SHA-256/SHA-512, HMAC, PBKDF2 and a CSPRNG).
LibTomCrypt itself is in the public domain.

License: GPL-2.0-only, matching the rest of this project.

## System libraries

Windows builds link against `bcrypt.dll` for `BCryptGenRandom`. This is an
operating system component and is not distributed with this project.

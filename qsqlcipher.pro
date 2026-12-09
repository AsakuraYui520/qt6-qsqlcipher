# Standalone qmake project for the QSQLCipher SQL driver plugin.
#
# Out-of-source build:
#   mkdir build-qmake && cd build-qmake
#   qmake ../qsqlcipher.pro
#   mingw32-make / nmake / make
#
# The plugin is written to <build>/plugins/sqldrivers.

TEMPLATE = lib
TARGET = qsqlcipher
CONFIG += plugin c++17
CONFIG -= app_bundle

QT += core sql core-private sql-private

DESTDIR = $$OUT_PWD/plugins/sqldrivers

INCLUDEPATH += \
    $$PWD/src/plugins/qsqlcipher \
    $$PWD/3rdparty/sqlcipher \
    $$PWD/3rdparty/minicrypt

DEPENDPATH += $$INCLUDEPATH

HEADERS += \
    $$PWD/src/plugins/qsqlcipher/qsql_sqlite_p.h \
    $$PWD/src/plugins/qsqlcipher/qsql_sqlite_vfs_p.h

SOURCES += \
    $$PWD/src/plugins/qsqlcipher/qsql_sqlite.cpp \
    $$PWD/src/plugins/qsqlcipher/qsql_sqlite_vfs.cpp \
    $$PWD/src/plugins/qsqlcipher/smain.cpp \
    $$PWD/3rdparty/sqlcipher/sqlite3.c \
    $$PWD/3rdparty/minicrypt/mc_aes.c \
    $$PWD/3rdparty/minicrypt/mc_aesni.c \
    $$PWD/3rdparty/minicrypt/mc_aes_arm64.c \
    $$PWD/3rdparty/minicrypt/mc_hash.c \
    $$PWD/3rdparty/minicrypt/mc_hmac.c \
    $$PWD/3rdparty/minicrypt/mc_pbkdf2.c \
    $$PWD/3rdparty/minicrypt/mc_prng.c \
    $$PWD/3rdparty/minicrypt/mc_random.c \
    $$PWD/3rdparty/minicrypt/mc_registry.c

DISTFILES += $$PWD/src/plugins/qsqlcipher/sqlcipher.json

DEFINES += \
    QT_NO_CAST_FROM_ASCII \
    QT_NO_CAST_TO_ASCII \
    QT_USE_QSTRINGBUILDER \
    SQLITE_TEMP_STORE=2 \
    SQLITE_HAS_CODEC \
    SQLITE_EXTRA_INIT_MUTEXED=sqlcipher_extra_init \
    SQLITE_EXTRA_INIT=sqlcipher_extra_init \
    SQLITE_EXTRA_SHUTDOWN=sqlcipher_extra_shutdown \
    SQLITE_ENABLE_COLUMN_METADATA \
    SQLITE_ENABLE_FTS3 \
    SQLITE_ENABLE_FTS3_PARENTHESIS \
    SQLITE_ENABLE_FTS4 \
    SQLITE_ENABLE_FTS5 \
    SQLITE_ENABLE_GEOPOLY \
    SQLITE_ENABLE_JSON1 \
    SQLITE_ENABLE_MATH_FUNCTIONS \
    SQLITE_ENABLE_RTREE \
    SQLITE_OMIT_COMPLETE \
    SQLCIPHER_CRYPTO_LIBTOMCRYPT

# Rename the embedded SQLite/SQLCipher API (sqlite3_* -> sqlcipher3_*) so the
# plugin can coexist with Qt's qsqlite driver.  The C++ sources include the
# prefix header themselves; the third-party amalgamation needs it forced on
# the command line.  Regenerate the header with prefix_symbols.py after
# upgrading SQLCipher.
PREFIX_HEADER = $$PWD/3rdparty/sqlcipher/sqlcipher_prefix.h
msvc: QMAKE_CFLAGS += /FI$$PREFIX_HEADER
else: QMAKE_CFLAGS += -include $$PREFIX_HEADER

win32 {
    DEFINES += SQLITE_OMIT_LOAD_EXTENSION
    win32-g++: LIBS += -lbcrypt
    win32-msvc*: LIBS += bcrypt.lib
}

win32-msvc* {
    DEFINES += HAVE_LOCALTIME_S=1
}

unix {
    DEFINES += HAVE_USLEEP=1
}

linux {
    DEFINES += HAVE_POSIX_FALLOCATE=1
}

CONFIG(release, debug|release): DEFINES += NDEBUG

target.path = $$[QT_INSTALL_PLUGINS]/sqldrivers
INSTALLS += target

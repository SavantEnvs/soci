// Shared helper: confine fuzzed SQL to the in-memory database.
// ATTACH (and VACUUM INTO, which attaches internally) is disabled with SQLITE_LIMIT_ATTACHED=0 and
// PRAGMAs are denied by the authorizer, so a fuzzed statement cannot create or open files. A
// progress handler aborts a statement after a fixed number of VM steps (a deterministic step count,
// not a wall-clock timer) so recursive CTEs / huge joins stop instead of running forever: those are
// SQLite's documented resource-control knobs, not SOCI code.
#pragma once
#include <sqlite3.h>   // SOCI only forward-declares sqlite_api::sqlite3
#include "soci/soci.h"
#include "soci/sqlite3/soci-sqlite3.h"

static int fuzz_authorizer(void*, int action, const char*, const char*, const char*, const char*)
{
    return (action == SQLITE_PRAGMA || action == SQLITE_ATTACH || action == SQLITE_DETACH)
        ? SQLITE_DENY : SQLITE_OK;
}

static int fuzz_progress(void* p)
{
    int* n = static_cast<int*>(p);
    return ++*n > 2000 ? 1 : 0;   // called every 100 VM ops -> ~200k ops per input
}

static void guard_session(soci::session& sql, int* steps)
{
    auto* be = static_cast<soci::sqlite3_session_backend*>(sql.get_backend());
    ::sqlite3* db = reinterpret_cast<::sqlite3*>(be->conn_);
    ::sqlite3_limit(db, SQLITE_LIMIT_ATTACHED, 0);
    ::sqlite3_limit(db, SQLITE_LIMIT_LENGTH, 1 << 20);
    ::sqlite3_set_authorizer(db, fuzz_authorizer, nullptr);
    ::sqlite3_progress_handler(db, 100, fuzz_progress, steps);
}

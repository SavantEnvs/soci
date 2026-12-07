// Fuzz SOCI's "simple" C API (soci-simple.h, core soci-simple.cpp) on an in-memory sqlite3
// session. The input is a byte-coded program: each opcode picks an operation on one statement
// handle (prepare one of a fixed set of queries, register into/use elements and vectors with
// fuzzed names, set use values from fuzzed bytes - including date strings - execute, fetch, and
// read back intos/uses by fuzzed positions/indices, blob ops). Errors are reported through
// soci_statement_state. The harness follows the API's contract the way a real caller does: a
// statement is prepared once, and execute/fetch run only on a statement whose soci_prepare
// succeeded. A failed prepare leaves the statement half-built (into/use elements registered with
// no backend - the C++ API would have thrown), so the harness destroys and recreates it, as a
// caller checking soci_statement_state would. Queries come from a fixed list so the fuzzed bytes
// reach soci-simple's bookkeeping and conversions, not arbitrary SQL.
#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
#include "soci/soci-simple.h"
#include "soci/sqlite3/soci-sqlite3.h"

namespace {

struct Reader
{
    const uint8_t* p; size_t n;
    bool empty() const { return n == 0; }
    uint8_t byte() { if (!n) return 0; --n; return *p++; }
    int small() { return static_cast<int>(byte() % 8) - 1; }   // -1..6 (positions/indices)
    std::string str()
    {
        size_t len = byte() % 32;
        if (len > n) len = n;
        std::string s(reinterpret_cast<const char*>(p), len);
        p += len; n -= len;
        return s;
    }
    long long i64()
    {
        long long v = 0;
        for (int i = 0; i < 8; ++i) v = (v << 8) | byte();
        return v;
    }
};

const char* const kQueries[] = {
    "create table t(a, b, c)",
    "insert into t(a, b, c) values(:a, :b, :c)",
    "select a, b, c from t",
    "select a from t where b = :b",
    "select count(*), max(a), min(c) from t",
    "update t set c = :c where a = :a",
    "delete from t where a = :a",
    "select :a, :b",
};
const char* const kNames[] = {"a", "b", "c", "x", ""};

}  // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    soci::register_factory_sqlite3();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    session_handle s = soci_create_session("sqlite3://db=:memory:");
    if (!s) return 0;
    if (soci_session_state(s) == 0) { soci_destroy_session(s); return 0; }

    Reader r{data, size};
    statement_handle st = soci_create_statement(s);
    blob_handle bl = soci_create_blob(s);
    bool prepared = false;   // soci_prepare succeeded on the current statement
    int ops = 0;
    while (!r.empty() && ops++ < 256)
    {
        uint8_t op = r.byte();
        const char* name = kNames[r.byte() % 5];
        std::string nm = (op & 0x80) ? r.str() : std::string(name);   // sometimes a fuzzed name
        const char* n = nm.c_str();
        switch (op % 40)
        {
        case 0:
            soci_destroy_statement(st);
            st = soci_create_statement(s);
            prepared = false;
            break;
        case 1: {
            const char* q = kQueries[r.byte() % 8];
            if (prepared) break;   // a statement is prepared once; op 0 starts a new one
            soci_prepare(st, q);
            if (soci_statement_state(st)) { prepared = true; break; }
            soci_destroy_statement(st);   // failed prepare: discard the half-built statement
            st = soci_create_statement(s);
            break;
        }
        case 2: { int x = r.byte() & 1; if (prepared) soci_execute(st, x); break; }
        case 3: if (prepared) soci_fetch(st); break;
        case 4: (void)soci_got_data(st); (void)soci_get_affected_rows(st); break;
        case 5: soci_into_string(st); break;
        case 6: soci_into_int(st); break;
        case 7: soci_into_long_long(st); break;
        case 8: soci_into_double(st); break;
        case 9: soci_into_date(st); break;
        case 10: soci_into_blob(st); break;
        case 11: soci_into_string_v(st); break;
        case 12: soci_into_int_v(st); break;
        case 13: soci_into_date_v(st); break;
        case 14: soci_into_resize_v(st, r.byte() % 8); break;
        case 15: soci_use_string(st, n); break;
        case 16: soci_use_int(st, n); break;
        case 17: soci_use_double(st, n); break;
        case 18: soci_use_date(st, n); break;
        case 19: soci_use_blob(st, n); break;
        case 20: soci_use_string_v(st, n); break;
        case 21: soci_use_date_v(st, n); break;
        case 22: soci_use_resize_v(st, r.byte() % 8); break;
        case 23: { std::string v = r.str(); soci_set_use_string(st, n, v.c_str()); break; }
        case 24: soci_set_use_int(st, n, static_cast<int>(r.i64())); break;
        case 25: soci_set_use_long_long(st, n, r.i64()); break;
        case 26: { long long v = r.i64(); double d; static_assert(sizeof d == sizeof v, "");
                   __builtin_memcpy(&d, &v, sizeof d); soci_set_use_double(st, n, d); break; }
        case 27: { std::string v = r.str(); soci_set_use_date(st, n, v.c_str()); break; }
        case 28: soci_set_use_state(st, n, r.byte() & 1); break;
        case 29: { int i = r.small(); std::string v = r.str();
                   soci_set_use_string_v(st, n, i, v.c_str()); break; }
        case 30: { int i = r.small(); std::string v = r.str();
                   soci_set_use_date_v(st, n, i, v.c_str()); break; }
        case 31: soci_set_use_blob(st, n, bl); break;
        case 32: {
            int pos = r.small();
            (void)soci_get_into_state(st, pos);
            (void)soci_get_into_string(st, pos);
            (void)soci_get_into_int(st, pos);
            (void)soci_get_into_long_long(st, pos);
            (void)soci_get_into_double(st, pos);
            (void)soci_get_into_date(st, pos);
            break;
        }
        case 33: {
            int pos = r.small(), idx = r.small();
            (void)soci_into_get_size_v(st);
            (void)soci_get_into_state_v(st, pos, idx);
            (void)soci_get_into_string_v(st, pos, idx);
            (void)soci_get_into_int_v(st, pos, idx);
            (void)soci_get_into_date_v(st, pos, idx);
            break;
        }
        case 34:
            (void)soci_get_use_state(st, n);
            (void)soci_get_use_string(st, n);
            (void)soci_get_use_int(st, n);
            (void)soci_get_use_double(st, n);
            (void)soci_get_use_date(st, n);
            (void)soci_use_get_size_v(st);
            break;
        case 35: { std::string v = r.str(); soci_blob_write(bl, r.small(), v.data(), (int)v.size()); break; }
        case 36: { std::string v = r.str(); soci_blob_append(bl, v.data(), (int)v.size()); break; }
        case 37: { char buf[64]; int len = soci_blob_get_len(bl);
                   int want = r.byte() % 64; soci_blob_read(bl, r.small(), buf, want < len ? want : len);
                   break; }
        case 38: soci_blob_trim(bl, r.small()); break;
        case 39: {
            int pos = r.small();
            blob_handle b = soci_get_into_blob(st, pos);
            if (b && soci_statement_state(st)) (void)soci_blob_get_len(b);
            break;
        }
        }
        (void)soci_statement_state(st);
        (void)soci_statement_error_message(st);
    }
    soci_destroy_blob(bl);
    soci_destroy_statement(st);
    soci_destroy_session(s);
    return 0;
}

// Fuzz SOCI connection-string parsing and the sqlite3 backend's option handling.
//  * connection_parameters("sqlite3://" + input): backend-name split + factory lookup.
//  * connection_parameters(sqlite3, input).extract_options_from_space_separated_string() and
//    build_string_from_options() (quoting), re-parsed once more to check the round trip.
//  * a real sqlite3 session opened from the rebuilt string with every fuzzed option kept, but the
//    database pinned to ":memory:" so no file is created. "synchronous"/"foreign_keys" are pasted
//    verbatim into a PRAGMA by the backend, so they are kept only when alphanumeric: otherwise a
//    fuzzed value would run arbitrary SQL (ATTACH ... writes files outside the scratch dir).
#include <cstdint>
#include <cstddef>
#include <cctype>
#include <string>
#include <exception>
#include "soci/soci.h"
#include "soci/sqlite3/soci-sqlite3.h"

using namespace soci;

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    register_factory_sqlite3();   // static build: make "sqlite3://" resolvable by name
    return 0;
}

static bool alnum_only(std::string const& s)
{
    for (unsigned char c : s)
        if (!std::isalnum(c)) return false;
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    std::string input(reinterpret_cast<const char*>(data), size);

    try
    {
        connection_parameters full("sqlite3://" + input);
        (void)full.get_connect_string();
    }
    catch (std::exception const&) {}

    std::string rebuilt;
    try
    {
        connection_parameters cp(soci::sqlite3, input);
        cp.extract_options_from_space_separated_string();
        rebuilt = cp.build_string_from_options('"');
        connection_parameters again(soci::sqlite3, rebuilt);
        again.extract_options_from_space_separated_string();
        (void)again.build_string_from_options('\'');

        std::string v;
        cp.extract_option("db", v);
        cp.extract_option("dbname", v);
        if (cp.get_option("synchronous", v) && !alnum_only(v)) cp.extract_option("synchronous", v);
        if (cp.get_option("foreign_keys", v) && !alnum_only(v)) cp.extract_option("foreign_keys", v);
        cp.set_option("db", ":memory:");
        std::string opts = cp.build_string_from_options('"');
        connection_parameters open(soci::sqlite3, opts);
        session sql(open);
        int one = 0;
        sql << "select 1", into(one);
    }
    catch (std::exception const&) {}
    return 0;
}

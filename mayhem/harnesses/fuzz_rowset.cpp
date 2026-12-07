// Fuzz SOCI's dynamic row interface on the sqlite3 backend: each input line is one SQL statement,
// prepared through soci::session and iterated as rowset<row>; every column is read back through
// the type SOCI describes for it (sqlite3 describe_column, row/holder conversions, std::tm parsing).
#include <cstdint>
#include <cstddef>
#include <ctime>
#include <string>
#include <exception>
#include "sqlite_guard.h"

using namespace soci;

static void read_row(row const& r)
{
    for (std::size_t i = 0; i < r.size(); ++i)
    {
        if (r.get_indicator(i) == i_null)
            continue;
        column_properties const& p = r.get_properties(i);
        (void)p.get_name();
        try
        {
            switch (p.get_db_type())
            {
            case db_string: case db_xml: (void)r.get<std::string>(i); break;
            case db_wstring: (void)r.get<std::wstring>(i); break;
            case db_int8: (void)r.get<int8_t>(i); break;
            case db_uint8: (void)r.get<uint8_t>(i); break;
            case db_int16: (void)r.get<int16_t>(i); break;
            case db_uint16: (void)r.get<uint16_t>(i); break;
            case db_int32: (void)r.get<int32_t>(i); break;
            case db_uint32: (void)r.get<uint32_t>(i); break;
            case db_int64: (void)r.get<int64_t>(i); break;
            case db_uint64: (void)r.get<uint64_t>(i); break;
            case db_double: (void)r.get<double>(i); break;
            case db_date: (void)r.get<std::tm>(i); break;
            case db_blob: (void)r.get<std::string>(i); break;
            }
        }
        catch (std::exception const&) {}
        // Also read every column as a string: a common, type-agnostic access path.
        try { (void)r.get<std::string>(i); } catch (std::exception const&) {}
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    std::string input(reinterpret_cast<const char*>(data), size);
    int steps = 0;
    try
    {
        session sql(soci::sqlite3, ":memory:");
        guard_session(sql, &steps);
        std::size_t pos = 0;
        int n = 0;
        while (pos <= input.size() && n++ < 32)
        {
            std::size_t nl = input.find('\n', pos);
            if (nl == std::string::npos) nl = input.size();
            std::string stmt = input.substr(pos, nl - pos);
            pos = nl + 1;
            if (stmt.empty()) continue;
            steps = 0;
            try
            {
                rowset<row> rs = (sql.prepare << stmt);
                int rows = 0;
                for (auto it = rs.begin(); it != rs.end() && rows < 256; ++it, ++rows)
                    read_row(*it);
            }
            catch (std::exception const&) {}
        }
    }
    catch (std::exception const&) {}
    return 0;
}

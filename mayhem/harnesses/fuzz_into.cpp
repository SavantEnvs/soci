// Fuzz SOCI's typed fetch conversions on the sqlite3 backend. The input is split on '\n' into cell
// values stored (bound through use()) as TEXT or BLOB in an untyped column, then read back with
// into() as every supported C++ type, scalar with an indicator and as std::vector batch fetches.
// This drives standard-into-type / vector-into-type: text->integer/double parsing, std::tm parsing
// and blob/string copies.
#include <cstdint>
#include <cstddef>
#include <ctime>
#include <string>
#include <vector>
#include <exception>
#include "sqlite_guard.h"

using namespace soci;

template <typename T>
static void fetch_scalar(session& sql, int row)
{
    try
    {
        T v{};
        indicator ind;
        sql << "select v from t where id = :id", use(row), into(v, ind);
    }
    catch (std::exception const&) {}
}

template <typename T>
static void fetch_vector(session& sql)
{
    try
    {
        std::vector<T> v(4);
        std::vector<indicator> inds(4);
        statement st = (sql.prepare << "select v from t order by id", into(v, inds));
        st.execute();
        int guard = 0;
        while (st.fetch() && ++guard < 64) { v.resize(4); inds.resize(4); }
    }
    catch (std::exception const&) {}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size == 0) return 0;
    std::string input(reinterpret_cast<const char*>(data) + 1, size - 1);
    const uint8_t blobMask = data[0];
    int steps = 0;
    try
    {
        session sql(soci::sqlite3, ":memory:");
        guard_session(sql, &steps);
        sql << "create table t(id integer primary key, v)";

        std::size_t pos = 0;
        int id = 0;
        while (pos <= input.size() && id < 16)
        {
            std::size_t nl = input.find('\n', pos);
            if (nl == std::string::npos) nl = input.size();
            std::string cell = input.substr(pos, nl - pos);
            pos = nl + 1;
            if (blobMask & (1u << (id % 8)))
            {
                blob b(sql);
                if (!cell.empty()) b.write_from_start(cell.data(), cell.size());
                sql << "insert into t(id, v) values(:i, :v)", use(id), use(b);
            }
            else
            {
                sql << "insert into t(id, v) values(:i, :v)", use(id), use(cell);
            }
            ++id;
        }

        for (int r = 0; r < id; ++r)
        {
            fetch_scalar<std::string>(sql, r);
            fetch_scalar<int8_t>(sql, r);
            fetch_scalar<uint8_t>(sql, r);
            fetch_scalar<int16_t>(sql, r);
            fetch_scalar<uint16_t>(sql, r);
            fetch_scalar<int32_t>(sql, r);
            fetch_scalar<uint32_t>(sql, r);
            fetch_scalar<int64_t>(sql, r);
            fetch_scalar<uint64_t>(sql, r);
            fetch_scalar<double>(sql, r);
            fetch_scalar<std::tm>(sql, r);
            fetch_scalar<std::wstring>(sql, r);
            try
            {
                blob b(sql);
                indicator ind;
                sql << "select v from t where id = :id", use(r), into(b, ind);
                std::size_t len = b.get_len();
                if (len)
                {
                    std::vector<char> buf(len);
                    b.read_from_start(buf.data(), len);
                    b.append("x", 1);
                    b.trim(len / 2);
                }
            }
            catch (std::exception const&) {}
        }

        fetch_vector<std::string>(sql);
        fetch_vector<int8_t>(sql);
        fetch_vector<uint16_t>(sql);
        fetch_vector<int32_t>(sql);
        fetch_vector<uint32_t>(sql);
        fetch_vector<int64_t>(sql);
        fetch_vector<uint64_t>(sql);
        fetch_vector<double>(sql);
        fetch_vector<std::tm>(sql);
    }
    catch (std::exception const&) {}
    return 0;
}

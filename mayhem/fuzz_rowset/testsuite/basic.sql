create table t(a integer, b text, c real, d date, e blob)
insert into t values(1, "x", 2.5, "2024-01-02 03:04:05", x'00ff')
select * from t
select 1, null, 3.5, "abc", x'0102'

with recursive c(x) as (select 1 union all select x+1 from c limit 20) select x, x*1.5, cast(x as text) from c

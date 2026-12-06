# logstat

A fast, single-pass summary of web server access logs (Apache / Nginx
Common and Combined Log Format), written in plain C99 with no dependencies.

```
$ ./logstat tests/sample.log
Requests:         17
Malformed lines:  1

Status codes:
  2xx       9   52.9%
  3xx       2   11.8%
  4xx       5   29.4%
  5xx       1    5.9%

Top 5 IPs:
       5  192.168.1.10
       4  10.0.0.5
       3  198.51.100.23
       3  203.0.113.7
       2  2001:db8::1

Top 5 paths:
       5  /index.html
       2  /about
       2  /api/data?id=8
       2  /api/login
       1  /.env

Requests per hour:
  09  ####################                      4
  13  ########################################  8
  14  ####################                      4
  23  #####                                     1
```

## Features

- reads one or more files, or standard input (`-`)
- status code classes with percentages
- top N client IPs (IPv4 and IPv6) and requested paths: `-n N`
- hourly histogram
- filter by status class, e.g. only 4xx errors: `-s 4` — handy for spotting
  bots probing `/wp-login.php` or `/.env`
- malformed lines are counted and skipped, never fatal

## Build and test

Requires a C99 compiler and `make` (Linux, macOS or WSL).

```sh
make            # build ./logstat
make test       # 6 tests: report, filters, stdin, empty input, exit codes
make asan       # the same tests under AddressSanitizer + UBSan
make valgrind   # leak check
```

Compiles without warnings with `-std=c99 -Wall -Wextra -pedantic`
(also clean with clang `-Wshadow -Wconversion`). In a test with 200,000
log lines the sanitizer build finished in about 0.6 s.

## How it works

- **One pass** over the input with `getline()`: memory grows with the number
  of unique IPs and paths, not with the size of the log.
- **Counting** uses a small open-addressing hash table (FNV-1a hash, linear
  probing, grows at 70 % load).
- **Top N**: entries are copied to an array and sorted with `qsort` by count;
  ties are sorted by name so the output is stable.

## Limitations

- Expects the standard Common/Combined Log Format. A custom format needs a
  change in `parse_record()` only.
- Paths are counted with their query string (`/api?id=1` and `/api?id=2`
  are different entries).

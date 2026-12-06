CC     ?= gcc
CFLAGS := -std=c99 -Wall -Wextra -pedantic -O2

.PHONY: all test asan valgrind clean

all: logstat

logstat: src/logstat.c
	$(CC) $(CFLAGS) $< -o $@

test: logstat
	sh tests/run_tests.sh ./logstat

# Same tests with AddressSanitizer + UndefinedBehaviorSanitizer
asan: src/logstat.c
	$(CC) -std=c99 -Wall -Wextra -pedantic -g -fsanitize=address,undefined -fno-omit-frame-pointer $< -o logstat-asan
	sh tests/run_tests.sh ./logstat-asan

valgrind: logstat
	valgrind --leak-check=full --error-exitcode=1 ./logstat tests/sample.log >/dev/null

clean:
	rm -f logstat logstat-asan

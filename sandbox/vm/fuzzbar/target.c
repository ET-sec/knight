/* Slice 3.1 fuzzing bar: a small persistent-mode target whose execs per second
   AFL++ measures under runsc and under runc. Parses a length-prefixed record. */
#include <stdint.h>
#include <string.h>
#include <unistd.h>

__AFL_FUZZ_INIT();

static int parse(const uint8_t *d, size_t n) {
  if (n < 4) return 0;
  uint16_t len = (uint16_t)(d[0] << 8 | d[1]);
  if (d[2] != 'K' || len > n - 4) return 0;
  int sum = 0;
  for (size_t i = 4; i < 4 + (size_t)len; i++) sum += d[i] ^ d[3];
  return sum;
}

int main(void) {
  __AFL_INIT();
  unsigned char *buf = __AFL_FUZZ_TESTCASE_BUF;
  while (__AFL_LOOP(100000)) {
    int len = __AFL_FUZZ_TESTCASE_LEN;
    parse(buf, (size_t)len);
  }
  return 0;
}

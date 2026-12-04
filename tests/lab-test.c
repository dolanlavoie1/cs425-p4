#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "harness/unity.h"
#include "../src/lab.h"

/* ---------- helpers ---------- */

static uint8_t g_src[4], g_dst[4];
static uint16_t g_sport, g_dport;

void setUp(void)
{
  static const uint8_t a[4] = {10, 0, 0, 1}, b[4] = {10, 0, 0, 2};
  memcpy(g_src, a, 4);
  memcpy(g_dst, b, 4);
  g_sport = 5000;
  g_dport = 80;
}

void tearDown(void) {}

static void put16(uint8_t *p, unsigned v)
{
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)v;
}

static void put32(uint8_t *p, uint32_t v)
{
  put16(p, v >> 16);
  put16(p + 2, v & 0xffff);
}

/* Build Ethernet + IPv4 (ihl words) + seg. Optionally fix the TCP/UDP checksum. */
static size_t build_frame(uint8_t *f, uint8_t proto, unsigned ihl, const uint8_t *seg,
                          size_t seglen, int fixl4)
{
  uint8_t *ip = f + 14;
  memset(f, 0, 14);
  f[0] = 0x02;
  f[6] = 0x04;
  put16(f + 12, 0x0800);
  memset(ip, 0, ihl * 4);
  ip[0] = (uint8_t)(0x40 | ihl);
  put16(ip + 2, (unsigned)(ihl * 4 + seglen));
  ip[8] = 64;
  ip[9] = proto;
  memcpy(ip + 12, g_src, 4);
  memcpy(ip + 16, g_dst, 4);
  for (size_t i = 20; i < ihl * 4; i++) {
    ip[i] = 1;
  }
  memcpy(ip + ihl * 4, seg, seglen);
  if (fixl4) {
    uint8_t *s = ip + ihl * 4;
    size_t off = proto == 6 ? 16 : 6;
    put16(s + off, 0);
    uint16_t c = l4_checksum(g_src, g_dst, proto, s, seglen);
    if (c == 0 && proto == 17) {
      c = 0xffff;
    }
    put16(s + off, c);
  }
  put16(ip + 10, inet_checksum(ip, ihl * 4));
  return 14 + ihl * 4 + seglen;
}

static void fix_ip(uint8_t *f)
{
  uint8_t *ip = f + 14;
  put16(ip + 10, 0);
  put16(ip + 10, inet_checksum(ip, (size_t)(ip[0] & 15) * 4));
}

static size_t make_tcp(uint8_t *seg, uint8_t flags, size_t paylen, unsigned hl)
{
  memset(seg, 0, hl * 4 + paylen);
  put16(seg, g_sport);
  put16(seg + 2, g_dport);
  put32(seg + 4, 1);
  put16(seg + 14, 1024);
  seg[12] = (uint8_t)(hl << 4);
  seg[13] = flags;
  for (size_t i = 0; i < paylen; i++) {
    seg[hl * 4 + i] = 0xab;
  }
  return hl * 4 + paylen;
}

static size_t make_udp(uint8_t *seg, size_t paylen)
{
  memset(seg, 0, 8 + paylen);
  put16(seg, g_sport);
  put16(seg + 2, g_dport);
  put16(seg + 4, (unsigned)(8 + paylen));
  for (size_t i = 0; i < paylen; i++) {
    seg[8 + i] = 0x55;
  }
  return 8 + paylen;
}

static size_t tcp_frame(uint8_t *f, uint8_t flags, size_t paylen)
{
  uint8_t seg[200];
  size_t n = make_tcp(seg, flags, paylen, 5);
  return build_frame(f, 6, 5, seg, n, 1);
}

static size_t udp_frame(uint8_t *f, size_t paylen)
{
  uint8_t seg[200];
  size_t n = make_udp(seg, paylen);
  return build_frame(f, 17, 5, seg, n, 1);
}

static char line[256];
static flow_key key;

static void dec(const uint8_t *f, size_t len, uint32_t orig)
{
  memset(&key, 0, sizeof key);
  decode_frame(f, len, orig, line, sizeof line, &key);
}

static void dec_same(const uint8_t *f, size_t len)
{
  dec(f, len, (uint32_t)len);
}

/* pcap builders */
static void w16(uint8_t *p, unsigned v, int big)
{
  if (big) {
    put16(p, v);
  } else {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
  }
}

static void w32(uint8_t *p, uint32_t v, int big)
{
  if (big) {
    put32(p, v);
  } else {
    w16(p, v & 0xffff, 0);
    w16(p + 2, v >> 16, 0);
  }
}

static size_t pc_hdr(uint8_t *b, int big, unsigned major, uint32_t link)
{
  memset(b, 0, 24);
  w32(b, 0xa1b2c3d4u, big);
  w16(b + 4, major, big);
  w16(b + 6, 4, big);
  w32(b + 16, 65535, big);
  w32(b + 20, link, big);
  return 24;
}

static size_t pc_rec(uint8_t *b, int big, uint32_t sec, uint32_t usec, uint32_t cap,
                     uint32_t orig, const uint8_t *data, size_t dlen)
{
  w32(b, sec, big);
  w32(b + 4, usec, big);
  w32(b + 8, cap, big);
  w32(b + 12, orig, big);
  memcpy(b + 16, data, dlen);
  return 16 + dlen;
}

static int run(const uint8_t *d, size_t n, int summary, char *out, size_t osz, char *err, size_t esz)
{
  FILE *fo = tmpfile(), *fe = tmpfile();
  TEST_ASSERT_NOT_NULL(fo);
  TEST_ASSERT_NOT_NULL(fe);
  int rc = run_capture(d, n, summary, fo, fe);
  fflush(fo);
  fflush(fe);
  rewind(fo);
  rewind(fe);
  size_t a = fread(out, 1, osz - 1, fo);
  out[a] = '\0';
  size_t b = fread(err, 1, esz - 1, fe);
  err[b] = '\0';
  fclose(fo);
  fclose(fe);
  return rc;
}

/* ---------- get_greeting ---------- */

void test_get_greeting(void)
{
  char *g = get_greeting("Alice");
  TEST_ASSERT_NOT_NULL(g);
  TEST_ASSERT_EQUAL_STRING("Hello, Alice!", g);
  free(g);
  TEST_ASSERT_NULL(get_greeting(NULL));
  g = get_greeting("");
  TEST_ASSERT_EQUAL_STRING("Hello, !", g);
  free(g);
}

/* ---------- pcap reader ---------- */

void test_pcap_open_both_orders(void)
{
  uint8_t b[24];
  pcap_reader r;
  pc_hdr(b, 0, 2, 1);
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, b, 24));
  TEST_ASSERT_EQUAL(0, r.big_endian);
  TEST_ASSERT_EQUAL_UINT32(65535, r.snaplen);
  TEST_ASSERT_EQUAL_UINT(24, r.pos);
  pc_hdr(b, 1, 2, 1);
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, b, 24));
  TEST_ASSERT_EQUAL(1, r.big_endian);
  TEST_ASSERT_EQUAL_UINT32(65535, r.snaplen);
}

void test_pcap_open_errors(void)
{
  uint8_t b[24];
  pcap_reader r;
  pc_hdr(b, 0, 2, 1);
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT, pcap_open(&r, b, 0));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT, pcap_open(&r, b, 3));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT, pcap_open(&r, b, 7));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT, pcap_open(&r, b, 23));
  pc_hdr(b, 1, 2, 1);
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT, pcap_open(&r, b, 23));

  uint8_t ng[24] = {0x0a, 0x0d, 0x0d, 0x0a};
  TEST_ASSERT_EQUAL(PCAP_ERR_PCAPNG, pcap_open(&r, ng, 24));

  for (int i = 0; i < 4; i++) { /* near-pcapng prefixes are just bad magic */
    uint8_t nn[24] = {0x0a, 0x0d, 0x0d, 0x0a};
    nn[i] ^= 1;
    TEST_ASSERT_EQUAL(PCAP_ERR_MAGIC, pcap_open(&r, nn, 24));
  }
  uint8_t bad[24] = {1, 2, 3, 4};
  TEST_ASSERT_EQUAL(PCAP_ERR_MAGIC, pcap_open(&r, bad, 24));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT, pcap_open(&r, bad, 10));

  pc_hdr(b, 0, 3, 1);
  TEST_ASSERT_EQUAL(PCAP_ERR_VERSION, pcap_open(&r, b, 24));
  pc_hdr(b, 1, 3, 1);
  TEST_ASSERT_EQUAL(PCAP_ERR_VERSION, pcap_open(&r, b, 24));
  pc_hdr(b, 0, 2, 113);
  TEST_ASSERT_EQUAL(PCAP_ERR_LINKTYPE, pcap_open(&r, b, 24));
}

void test_pcap_next(void)
{
  for (int big = 0; big < 2; big++) {
    uint8_t buf[200];
    uint8_t data[5] = {1, 2, 3, 4, 5};
    size_t n = pc_hdr(buf, big, 2, 1);
    n += pc_rec(buf + n, big, 7, 9, 5, 100, data, 5);
    pcap_reader r;
    pcap_record rec;
    int done;
    TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, buf, n));
    TEST_ASSERT_EQUAL(PCAP_OK, pcap_next(&r, &rec, &done));
    TEST_ASSERT_EQUAL(0, done);
    TEST_ASSERT_EQUAL_UINT32(7, rec.ts_sec);
    TEST_ASSERT_EQUAL_UINT32(9, rec.ts_usec);
    TEST_ASSERT_EQUAL_UINT32(5, rec.caplen);
    TEST_ASSERT_EQUAL_UINT32(100, rec.origlen);
    TEST_ASSERT_EQUAL_MEMORY(data, rec.frame, 5);
    TEST_ASSERT_EQUAL(PCAP_OK, pcap_next(&r, &rec, &done));
    TEST_ASSERT_EQUAL(1, done);
  }
}

void test_pcap_next_errors(void)
{
  uint8_t buf[200];
  uint8_t data[5] = {1, 2, 3, 4, 5};
  pcap_reader r;
  pcap_record rec;
  int done;
  size_t n = pc_hdr(buf, 0, 2, 1);
  size_t full = n + pc_rec(buf + n, 0, 1, 2, 5, 5, data, 5);

  /* cut inside the record header */
  pcap_open(&r, buf, n + 7);
  TEST_ASSERT_EQUAL(PCAP_ERR_RECHDR, pcap_next(&r, &rec, &done));
  /* cut inside the record data */
  pcap_open(&r, buf, full - 2);
  TEST_ASSERT_EQUAL(PCAP_ERR_RECDATA, pcap_next(&r, &rec, &done));
  /* caplen larger than origlen */
  pc_rec(buf + n, 0, 1, 2, 5, 4, data, 5);
  pcap_open(&r, buf, full);
  TEST_ASSERT_EQUAL(PCAP_ERR_CAPLEN, pcap_next(&r, &rec, &done));
  /* caplen claims far more than the file holds, no overflow */
  pc_rec(buf + n, 0, 1, 2, 0xffffffffu, 0xffffffffu, data, 5);
  pcap_open(&r, buf, full);
  TEST_ASSERT_EQUAL(PCAP_ERR_RECDATA, pcap_next(&r, &rec, &done));
}

void test_pcap_strerror(void)
{
  for (int i = 0; i <= PCAP_ERR_CAPLEN; i++) {
    TEST_ASSERT_NOT_NULL(pcap_strerror((pcap_status)i));
    TEST_ASSERT_TRUE(strcmp(pcap_strerror((pcap_status)i), "unknown error") != 0);
  }
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_PCAPNG), "pcapng"));
  TEST_ASSERT_EQUAL_STRING("unknown error", pcap_strerror((pcap_status)99));
}

/* ---------- header parsers ---------- */

void test_parse_eth(void)
{
  uint8_t f[14] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0x08, 0x06};
  eth_hdr e;
  TEST_ASSERT_EQUAL(PARSE_SHORT, parse_eth(f, 13, &e));
  TEST_ASSERT_EQUAL(PARSE_OK, parse_eth(f, 14, &e));
  TEST_ASSERT_EQUAL_UINT8(1, e.dst[0]);
  TEST_ASSERT_EQUAL_UINT8(12, e.src[5]);
  TEST_ASSERT_EQUAL_UINT16(0x0806, e.type);
}

static void mk_arp(uint8_t *a, unsigned op)
{
  memset(a, 0, 28);
  put16(a, 1);
  put16(a + 2, 0x0800);
  a[4] = 6;
  a[5] = 4;
  put16(a + 6, op);
  uint8_t sha[6] = {0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f};
  memcpy(a + 8, sha, 6);
  uint8_t spa[4] = {68, 85, 2, 1};
  memcpy(a + 14, spa, 4);
  uint8_t tpa[4] = {68, 85, 2, 101};
  memcpy(a + 24, tpa, 4);
}

void test_parse_arp(void)
{
  uint8_t a[28];
  arp_pkt p;
  mk_arp(a, 2);
  TEST_ASSERT_EQUAL(PARSE_SHORT, parse_arp(a, 27, &p));
  TEST_ASSERT_EQUAL(PARSE_OK, parse_arp(a, 28, &p));
  TEST_ASSERT_EQUAL_UINT16(2, p.op);
  TEST_ASSERT_EQUAL_UINT8(0x5f, p.sha[2]);
  TEST_ASSERT_EQUAL_UINT8(68, p.spa[0]);
  TEST_ASSERT_EQUAL_UINT8(101, p.tpa[3]);
  mk_arp(a, 1);
  a[1] = 2;
  TEST_ASSERT_EQUAL(PARSE_BAD, parse_arp(a, 28, &p));
  mk_arp(a, 1);
  a[3] = 0x01;
  TEST_ASSERT_EQUAL(PARSE_BAD, parse_arp(a, 28, &p));
  mk_arp(a, 1);
  a[4] = 8;
  TEST_ASSERT_EQUAL(PARSE_BAD, parse_arp(a, 28, &p));
  mk_arp(a, 1);
  a[5] = 16;
  TEST_ASSERT_EQUAL(PARSE_BAD, parse_arp(a, 28, &p));
}

void test_parse_ipv4(void)
{
  uint8_t f[100];
  uint8_t seg[8];
  ipv4_hdr h;
  size_t n = make_udp(seg, 0);
  size_t fl = build_frame(f, 17, 5, seg, n, 1);
  uint8_t *ip = f + 14;
  size_t len = fl - 14;

  TEST_ASSERT_EQUAL(PARSE_OK, parse_ipv4(ip, len, 0, &h));
  TEST_ASSERT_EQUAL_UINT8(5, h.ihl);
  TEST_ASSERT_EQUAL_UINT16(28, h.total_len);
  TEST_ASSERT_EQUAL_UINT8(17, h.proto);
  TEST_ASSERT_EQUAL_UINT8(1, h.src[3]);
  TEST_ASSERT_EQUAL_UINT8(2, h.dst[3]);
  TEST_ASSERT_TRUE(h.hdr_cksum_ok);

  TEST_ASSERT_EQUAL(PARSE_SHORT, parse_ipv4(ip, 19, 0, &h));

  ip[0] = 0x65;
  TEST_ASSERT_EQUAL(PARSE_BAD, parse_ipv4(ip, len, 0, &h));
  ip[0] = 0x44;
  TEST_ASSERT_EQUAL(PARSE_BAD, parse_ipv4(ip, len, 0, &h));
  ip[0] = 0x4f; /* IHL 15 = 60 bytes, runs past 28 captured */
  TEST_ASSERT_EQUAL(PARSE_BAD, parse_ipv4(ip, len, 0, &h));
  ip[0] = 0x45;
  put16(ip + 2, 19);
  TEST_ASSERT_EQUAL(PARSE_BAD, parse_ipv4(ip, len, 0, &h));
  put16(ip + 2, 29); /* longer than captured */
  TEST_ASSERT_EQUAL(PARSE_BAD, parse_ipv4(ip, len, 0, &h));
  TEST_ASSERT_EQUAL(PARSE_OK, parse_ipv4(ip, len, 1, &h)); /* snaplen cut */
  put16(ip + 2, 28);
  ip[10] ^= 0xff;
  TEST_ASSERT_EQUAL(PARSE_OK, parse_ipv4(ip, len, 0, &h));
  TEST_ASSERT_FALSE(h.hdr_cksum_ok);
}

void test_parse_tcp(void)
{
  uint8_t s[40];
  tcp_hdr t;
  make_tcp(s, 0x12, 0, 5);
  put32(s + 4, 3127851020u);
  put32(s + 8, 7);
  put16(s + 16, 0xbeef);
  TEST_ASSERT_EQUAL(PARSE_SHORT, parse_tcp(s, 19, &t));
  TEST_ASSERT_EQUAL(PARSE_OK, parse_tcp(s, 20, &t));
  TEST_ASSERT_EQUAL_UINT16(5000, t.sport);
  TEST_ASSERT_EQUAL_UINT16(80, t.dport);
  TEST_ASSERT_EQUAL_UINT32(3127851020u, t.seq);
  TEST_ASSERT_EQUAL_UINT32(7, t.ack);
  TEST_ASSERT_EQUAL_UINT8(20, t.hlen);
  TEST_ASSERT_EQUAL_UINT8(0x12, t.flags);
  TEST_ASSERT_EQUAL_UINT16(1024, t.win);
  TEST_ASSERT_EQUAL_UINT16(0xbeef, t.cksum);
  s[12] = 4 << 4;
  TEST_ASSERT_EQUAL(PARSE_BAD, parse_tcp(s, 40, &t));
  s[12] = 6 << 4; /* 24 byte header, only 20 captured */
  TEST_ASSERT_EQUAL(PARSE_BAD, parse_tcp(s, 20, &t));
  TEST_ASSERT_EQUAL(PARSE_OK, parse_tcp(s, 24, &t));
  TEST_ASSERT_EQUAL_UINT8(24, t.hlen);
}

void test_parse_udp(void)
{
  uint8_t s[12];
  udp_hdr u;
  make_udp(s, 4);
  put16(s + 6, 0x1234);
  TEST_ASSERT_EQUAL(PARSE_SHORT, parse_udp(s, 7, &u));
  TEST_ASSERT_EQUAL(PARSE_OK, parse_udp(s, 8, &u));
  TEST_ASSERT_EQUAL_UINT16(5000, u.sport);
  TEST_ASSERT_EQUAL_UINT16(80, u.dport);
  TEST_ASSERT_EQUAL_UINT16(12, u.length);
  TEST_ASSERT_EQUAL_UINT16(0x1234, u.cksum);
  put16(s + 4, 7);
  TEST_ASSERT_EQUAL(PARSE_BAD, parse_udp(s, 8, &u));
}

void test_inet_checksum(void)
{
  uint8_t wiki[20] = {0x45, 0, 0, 0x73, 0, 0, 0x40, 0, 0x40, 0x11, 0, 0,
                      0xc0, 0xa8, 0, 1, 0xc0, 0xa8, 0, 0xc7};
  TEST_ASSERT_EQUAL_HEX16(0xffff, inet_checksum(wiki, 0));
  TEST_ASSERT_EQUAL_HEX16(0xb861, inet_checksum(wiki, 20));
  put16(wiki + 10, 0xb861);
  TEST_ASSERT_EQUAL_HEX16(0, inet_checksum(wiki, 20));
  /* odd length: trailing byte is padded with zero on the right */
  uint8_t odd[3] = {1, 2, 3};
  TEST_ASSERT_EQUAL_HEX16(0xfbfd, inet_checksum(odd, 3));
  /* carry that carries again: 0xffff + 0xffff + 1 = 0x1ffff */
  uint8_t carry[6] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x01};
  TEST_ASSERT_EQUAL_HEX16(0xfffe, inet_checksum(carry, 6));
  uint8_t ones[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
  TEST_ASSERT_EQUAL_HEX16(0, inet_checksum(ones, 6));
}

void test_l4_checksum(void)
{
  uint8_t seg[64];
  size_t n = make_tcp(seg, 0x10, 5, 5); /* odd payload */
  uint8_t f[200];
  build_frame(f, 6, 5, seg, n, 1);
  const uint8_t *s = f + 14 + 20;
  TEST_ASSERT_EQUAL_HEX16(0, l4_checksum(g_src, g_dst, 6, s, n));
  uint8_t copy[64];
  memcpy(copy, s, n);
  copy[20] ^= 1;
  TEST_ASSERT_TRUE(l4_checksum(g_src, g_dst, 6, copy, n) != 0);
  TEST_ASSERT_TRUE(l4_checksum(g_src, g_dst, 17, s, n) != 0);
}

void test_formatters(void)
{
  char b[32];
  uint8_t mac[6] = {0x00, 0x22, 0x5f, 0x4d, 0xAB, 0x6f};
  fmt_mac(mac, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("00:22:5f:4d:ab:6f", b);
  uint8_t ip[4] = {255, 0, 8, 101};
  fmt_ip(ip, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("255.0.8.101", b);
  fmt_tcp_flags(0, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("none", b);
  fmt_tcp_flags(0x10, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING(".", b);
  fmt_tcp_flags(0x02, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("S", b);
  fmt_tcp_flags(0x12, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("S.", b);
  fmt_tcp_flags(0x18, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("P.", b);
  fmt_tcp_flags(0xff, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("FSRPUEW.", b);
}

/* ---------- flow table ---------- */

void test_flow_table(void)
{
  flow_table t;
  flow_table_init(&t);
  TEST_ASSERT_EQUAL_UINT(0, t.count);
  flow_key k;
  memset(&k, 0, sizeof k);
  k.valid = 1;
  k.proto = 6;
  memcpy(k.src, g_src, 4);
  memcpy(k.dst, g_dst, 4);
  k.sport = 5000;
  k.dport = 80;
  TEST_ASSERT_EQUAL(0, flow_table_add(&t, &k, 60));
  TEST_ASSERT_EQUAL(0, flow_table_add(&t, &k, 40)); /* same direction */
  flow_key r = k; /* reverse direction */
  memcpy(r.src, g_dst, 4);
  memcpy(r.dst, g_src, 4);
  r.sport = 80;
  r.dport = 5000;
  TEST_ASSERT_EQUAL(0, flow_table_add(&t, &r, 100));
  TEST_ASSERT_EQUAL_UINT(1, t.count);
  TEST_ASSERT_EQUAL_UINT(3, t.items[0].packets);
  TEST_ASSERT_EQUAL_UINT(200, t.items[0].bytes);
  TEST_ASSERT_EQUAL_UINT8(1, t.items[0].key.src[3]); /* side A is first source */

  /* near misses are different flows */
  flow_key o = k;
  o.proto = 17;
  flow_table_add(&t, &o, 1);
  o = k;
  o.sport = 5001;
  flow_table_add(&t, &o, 1);
  o = k;
  o.dport = 81;
  flow_table_add(&t, &o, 1);
  o = k;
  o.src[3] = 9;
  flow_table_add(&t, &o, 1);
  o = k;
  o.dst[3] = 9;
  flow_table_add(&t, &o, 1);
  o = r;
  o.sport = 82;
  flow_table_add(&t, &o, 1);
  o = r;
  o.dport = 5002;
  flow_table_add(&t, &o, 1);
  o = r;
  o.src[3] = 8;
  flow_table_add(&t, &o, 1);
  o = r;
  o.dst[3] = 8;
  flow_table_add(&t, &o, 1);
  TEST_ASSERT_EQUAL_UINT(10, t.count); /* forces the table to grow past 8 */
  TEST_ASSERT_EQUAL_UINT(3, t.items[0].packets);

  char buf[512];
  FILE *f = tmpfile();
  print_flows(&t, f);
  rewind(f);
  size_t n = fread(buf, 1, sizeof buf - 1, f);
  buf[n] = '\0';
  fclose(f);
  TEST_ASSERT_EQUAL_INT(0, strncmp(buf, "TCP 10.0.0.1:5000 <> 10.0.0.2:80 packets=3 bytes=200\nUDP ", 56));
  flow_table_free(&t);
  TEST_ASSERT_NULL(t.items);
  TEST_ASSERT_EQUAL_UINT(0, t.count);
}

/* ---------- decode_frame ---------- */

void test_decode_ethernet(void)
{
  uint8_t f[100] = {0};
  dec_same(f, 13);
  TEST_ASSERT_EQUAL_STRING("malformed Ethernet", line);
  TEST_ASSERT_FALSE(key.valid);
  put16(f + 12, 0x86dd);
  dec_same(f, 60);
  TEST_ASSERT_EQUAL_STRING("Ethernet type=0x86dd", line);
  put16(f + 12, 0x0026);
  dec_same(f, 14);
  TEST_ASSERT_EQUAL_STRING("Ethernet type=0x0026", line);
}

void test_decode_arp(void)
{
  uint8_t f[60] = {0};
  put16(f + 12, 0x0806);
  mk_arp(f + 14, 2);
  dec_same(f, 60);
  TEST_ASSERT_EQUAL_STRING("ARP reply 68.85.2.1 is-at 00:22:5f:4d:5e:6f", line);
  mk_arp(f + 14, 1);
  dec_same(f, 42);
  TEST_ASSERT_EQUAL_STRING("ARP request who-has 68.85.2.101 tell 68.85.2.1", line);
  mk_arp(f + 14, 3);
  dec_same(f, 42);
  TEST_ASSERT_EQUAL_STRING("ARP op=3", line);
  dec_same(f, 14 + 27);
  TEST_ASSERT_EQUAL_STRING("malformed ARP", line);
  dec_same(f, 14);
  TEST_ASSERT_EQUAL_STRING("malformed ARP", line);
  mk_arp(f + 14, 1);
  f[14 + 5] = 6;
  dec_same(f, 60);
  TEST_ASSERT_EQUAL_STRING("malformed ARP", line);
}

void test_decode_ipv4_malformed(void)
{
  uint8_t f[200];
  size_t n = udp_frame(f, 5);
  dec_same(f, 14 + 19);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", line);
  f[14] = 0x65;
  dec_same(f, n);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", line);
  n = udp_frame(f, 5);
  f[14] = 0x44;
  dec_same(f, n);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", line);
  n = udp_frame(f, 5);
  f[14] = 0x4f;
  dec_same(f, n);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", line);
  n = udp_frame(f, 5);
  put16(f + 16, 19);
  dec_same(f, n);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", line);
  n = udp_frame(f, 5);
  put16(f + 16, 200);
  fix_ip(f);
  dec_same(f, n);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", line);
}

void test_decode_ipv4_other(void)
{
  uint8_t f[200];
  size_t n = udp_frame(f, 5);
  f[14 + 10] ^= 1;
  dec_same(f, n);
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=17 bad-header-cksum", line);
  TEST_ASSERT_FALSE(key.valid);

  n = udp_frame(f, 5);
  put16(f + 14 + 6, 0x2000);
  fix_ip(f);
  dec_same(f, n);
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=17 fragment", line);
  put16(f + 14 + 6, 0x00b9);
  fix_ip(f);
  dec_same(f, n);
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=17 fragment", line);
  put16(f + 14 + 6, 0x4000); /* DF alone is not a fragment */
  fix_ip(f);
  dec_same(f, n);
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:5000 > 10.0.0.2:80 len=5 cksum=ok", line);

  uint8_t seg[8] = {0};
  n = build_frame(f, 1, 5, seg, 8, 0);
  dec_same(f, n);
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=1", line);
  n = build_frame(f, 47, 5, seg, 8, 0);
  dec_same(f, n);
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=47", line);
  TEST_ASSERT_FALSE(key.valid);
}

void test_decode_tcp(void)
{
  uint8_t f[300], seg[200];
  size_t n = tcp_frame(f, 0x02, 0);
  dec_same(f, n);
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=0 win=1024 len=0 cksum=ok", line);
  TEST_ASSERT_TRUE(key.valid);
  TEST_ASSERT_EQUAL_UINT8(6, key.proto);
  TEST_ASSERT_EQUAL_UINT16(5000, key.sport);
  TEST_ASSERT_EQUAL_UINT16(80, key.dport);
  TEST_ASSERT_EQUAL_UINT8(2, key.dst[3]);

  n = tcp_frame(f, 0x00, 0);
  dec_same(f, n);
  TEST_ASSERT_NOT_NULL(strstr(line, "[none]"));

  n = tcp_frame(f, 0x18, 77); /* odd payload, PSH+ACK */
  dec_same(f, n);
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:5000 > 10.0.0.2:80 [P.] seq=1 ack=0 win=1024 len=77 cksum=ok", line);

  /* corrupted payload */
  f[n - 1] ^= 0x40;
  dec_same(f, n);
  TEST_ASSERT_NOT_NULL(strstr(line, "len=77 cksum=bad"));

  /* header with options: 24 byte TCP header inside a 24 byte IP header */
  size_t sl = make_tcp(seg, 0x10, 3, 6);
  n = build_frame(f, 6, 6, seg, sl, 1);
  dec_same(f, n);
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:5000 > 10.0.0.2:80 [.] seq=1 ack=0 win=1024 len=3 cksum=ok", line);

  /* IP options: transport header is not at byte 20 */
  sl = make_tcp(seg, 0x02, 0, 5);
  n = build_frame(f, 6, 8, seg, sl, 1);
  dec_same(f, n);
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=0 win=1024 len=0 cksum=ok", line);
}

void test_decode_tcp_padding_and_snaplen(void)
{
  uint8_t f[200];
  size_t n = tcp_frame(f, 0x10, 0); /* 54 bytes */
  memset(f + n, 0, 6);
  dec_same(f, 60); /* padded to 60: still len=0 and ok */
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:5000 > 10.0.0.2:80 [.] seq=1 ack=0 win=1024 len=0 cksum=ok", line);
  memset(f + n, 0xff, 6); /* padding content is ignored */
  dec_same(f, 60);
  TEST_ASSERT_NOT_NULL(strstr(line, "len=0 cksum=ok"));

  n = tcp_frame(f, 0x18, 100); /* 154 bytes */
  dec(f, 96, (uint32_t)n);
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:5000 > 10.0.0.2:80 [P.] seq=1 ack=0 win=1024 len=100 cksum=partial", line);
  TEST_ASSERT_TRUE(key.valid);
  /* cut off inside the TCP header: no longer decodable */
  dec(f, 14 + 20 + 10, (uint32_t)n);
  TEST_ASSERT_EQUAL_STRING("malformed TCP", line);
}

void test_decode_tcp_malformed(void)
{
  uint8_t f[200];
  size_t n = tcp_frame(f, 0x02, 0);
  dec_same(f, 14 + 20 + 19);
  /* total length says 40 but only 19 captured, frame not snapped: malformed IPv4 */
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", line);

  /* TCP payload shorter than 20 bytes according to total length */
  uint8_t seg[19] = {0};
  n = build_frame(f, 6, 5, seg, 19, 0);
  dec_same(f, n);
  TEST_ASSERT_EQUAL_STRING("malformed TCP", line);

  /* data offset below 5 */
  n = tcp_frame(f, 0x02, 0);
  f[14 + 20 + 12] = 4 << 4;
  dec_same(f, n);
  TEST_ASSERT_EQUAL_STRING("malformed TCP", line);

  /* data offset runs past the segment */
  n = tcp_frame(f, 0x02, 0);
  f[14 + 20 + 12] = 15 << 4;
  dec_same(f, n);
  TEST_ASSERT_EQUAL_STRING("malformed TCP", line);
  TEST_ASSERT_FALSE(key.valid);
}

void test_decode_udp(void)
{
  uint8_t f[300], seg[200];
  size_t n = udp_frame(f, 5);
  dec_same(f, n);
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:5000 > 10.0.0.2:80 len=5 cksum=ok", line);
  TEST_ASSERT_TRUE(key.valid);
  TEST_ASSERT_EQUAL_UINT8(17, key.proto);

  f[n - 1] ^= 1;
  dec_same(f, n);
  TEST_ASSERT_NOT_NULL(strstr(line, "cksum=bad"));

  size_t sl = make_udp(seg, 5);
  n = build_frame(f, 17, 5, seg, sl, 0); /* checksum field zero */
  dec_same(f, n);
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:5000 > 10.0.0.2:80 len=5 cksum=none", line);

  /* padding: 8 + 0 payload, frame padded to 60 */
  n = udp_frame(f, 0);
  memset(f + n, 0, 60 - n);
  dec_same(f, 60);
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:5000 > 10.0.0.2:80 len=0 cksum=ok", line);

  /* IP options with UDP */
  sl = make_udp(seg, 4);
  n = build_frame(f, 17, 7, seg, sl, 1);
  dec_same(f, n);
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:5000 > 10.0.0.2:80 len=4 cksum=ok", line);

  /* snaplen cut with a checksum present */
  n = udp_frame(f, 100);
  dec(f, 60, (uint32_t)n);
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:5000 > 10.0.0.2:80 len=100 cksum=partial", line);
  /* snaplen cut and checksum zero: none wins */
  sl = make_udp(seg, 100);
  n = build_frame(f, 17, 5, seg, sl, 0);
  dec(f, 60, (uint32_t)n);
  TEST_ASSERT_NOT_NULL(strstr(line, "cksum=none"));
}

void test_decode_udp_malformed(void)
{
  uint8_t f[300], seg[200];
  uint8_t tiny[7] = {0};
  size_t n = build_frame(f, 17, 5, tiny, 7, 0);
  dec_same(f, n);
  TEST_ASSERT_EQUAL_STRING("malformed UDP", line);

  size_t sl = make_udp(seg, 5);
  put16(seg + 4, 7);
  n = build_frame(f, 17, 5, seg, sl, 0);
  dec_same(f, n);
  TEST_ASSERT_EQUAL_STRING("malformed UDP", line);

  sl = make_udp(seg, 5);
  put16(seg + 4, 14);
  n = build_frame(f, 17, 5, seg, sl, 0);
  dec_same(f, n);
  TEST_ASSERT_EQUAL_STRING("malformed UDP", line);
  TEST_ASSERT_FALSE(key.valid);

  /* snaplen cut inside the UDP header */
  n = udp_frame(f, 20);
  dec(f, 14 + 20 + 5, (uint32_t)n);
  TEST_ASSERT_EQUAL_STRING("malformed UDP", line);
}

/* ---------- run_capture ---------- */

void test_run_capture_report(void)
{
  for (int big = 0; big < 2; big++) {
    uint8_t cap[1000], f[200];
    size_t pos = pc_hdr(cap, big, 2, 1);
    size_t n = tcp_frame(f, 0x02, 0);
    pos += pc_rec(cap + pos, big, 100, 999999, (uint32_t)n, (uint32_t)n, f, n);
    /* reverse direction, one second later */
    uint8_t a[4];
    memcpy(a, g_src, 4);
    memcpy(g_src, g_dst, 4);
    memcpy(g_dst, a, 4);
    g_sport = 80;
    g_dport = 5000;
    n = tcp_frame(f, 0x12, 0);
    pos += pc_rec(cap + pos, big, 101, 500, (uint32_t)n, (uint32_t)n, f, n);
    setUp();
    uint8_t arp[60] = {0};
    put16(arp + 12, 0x0806);
    mk_arp(arp + 14, 1);
    pos += pc_rec(cap + pos, big, 101, 600, 42, 42, arp, 42);
    n = udp_frame(f, 5);
    pos += pc_rec(cap + pos, big, 102, 0, (uint32_t)n, (uint32_t)n, f, n);

    char out[2048], err[256];
    TEST_ASSERT_EQUAL(0, run(cap, pos, 0, out, sizeof out, err, sizeof err));
    TEST_ASSERT_EQUAL_STRING("", err);
    TEST_ASSERT_EQUAL_STRING(
        "1 0.000000 TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=0 win=1024 len=0 cksum=ok\n"
        "2 0.000501 TCP 10.0.0.2:80 > 10.0.0.1:5000 [S.] seq=1 ack=0 win=1024 len=0 cksum=ok\n"
        "3 0.000601 ARP request who-has 68.85.2.101 tell 68.85.2.1\n"
        "4 1.000001 UDP 10.0.0.1:5000 > 10.0.0.2:80 len=5 cksum=ok\n"
        "\n"
        "TCP 10.0.0.1:5000 <> 10.0.0.2:80 packets=2 bytes=108\n"
        "UDP 10.0.0.1:5000 <> 10.0.0.2:80 packets=1 bytes=47\n",
        out);

    TEST_ASSERT_EQUAL(0, run(cap, pos, 1, out, sizeof out, err, sizeof err));
    TEST_ASSERT_EQUAL_STRING(
        "TCP 10.0.0.1:5000 <> 10.0.0.2:80 packets=2 bytes=108\n"
        "UDP 10.0.0.1:5000 <> 10.0.0.2:80 packets=1 bytes=47\n",
        out);
  }
}

void test_run_capture_empty_and_negative_time(void)
{
  uint8_t cap[500], f[200];
  size_t pos = pc_hdr(cap, 0, 2, 1);
  char out[1024], err[256];
  TEST_ASSERT_EQUAL(0, run(cap, pos, 0, out, sizeof out, err, sizeof err));
  TEST_ASSERT_EQUAL_STRING("\n", out);
  TEST_ASSERT_EQUAL(0, run(cap, pos, 1, out, sizeof out, err, sizeof err));
  TEST_ASSERT_EQUAL_STRING("", out);

  put16(f + 12, 0x86dd);
  memset(f, 0, 14);
  put16(f + 12, 0x86dd);
  pos += pc_rec(cap + pos, 0, 10, 0, 14, 14, f, 14);
  pos += pc_rec(cap + pos, 0, 9, 500000, 14, 14, f, 14);
  TEST_ASSERT_EQUAL(0, run(cap, pos, 0, out, sizeof out, err, sizeof err));
  TEST_ASSERT_EQUAL_STRING("1 0.000000 Ethernet type=0x86dd\n2 -0.500000 Ethernet type=0x86dd\n\n", out);
}

void test_run_capture_errors(void)
{
  uint8_t cap[1000], f[200];
  char out[2048], err[256];
  uint8_t ng[40] = {0x0a, 0x0d, 0x0d, 0x0a};
  TEST_ASSERT_EQUAL(2, run(ng, sizeof ng, 0, out, sizeof out, err, sizeof err));
  TEST_ASSERT_NOT_NULL(strstr(err, "pcapng"));
  TEST_ASSERT_EQUAL_STRING("", out);

  size_t hdr = pc_hdr(cap, 0, 2, 1);
  TEST_ASSERT_EQUAL(2, run(cap, 7, 0, out, sizeof out, err, sizeof err)); /* cut in file header */
  TEST_ASSERT_NOT_NULL(strstr(err, "shorter"));

  size_t n = tcp_frame(f, 0x02, 0);
  size_t pos = hdr + pc_rec(cap + hdr, 0, 1, 0, (uint32_t)n, (uint32_t)n, f, n);
  size_t good = pos;
  pos += pc_rec(cap + pos, 0, 2, 0, (uint32_t)n, (uint32_t)n, f, n);

  /* cut in the second record's data: first frame printed, no summary, exit 2 */
  TEST_ASSERT_EQUAL(2, run(cap, pos - 5, 0, out, sizeof out, err, sizeof err));
  TEST_ASSERT_EQUAL_STRING(
      "1 0.000000 TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=0 win=1024 len=0 cksum=ok\n", out);
  TEST_ASSERT_NOT_NULL(strstr(err, "frame 2"));
  TEST_ASSERT_NOT_NULL(strstr(err, "data"));

  /* cut in the second record's header */
  TEST_ASSERT_EQUAL(2, run(cap, good + 9, 1, out, sizeof out, err, sizeof err));
  TEST_ASSERT_EQUAL_STRING("", out);
  TEST_ASSERT_NOT_NULL(strstr(err, "frame 2"));
  TEST_ASSERT_NOT_NULL(strstr(err, "header"));
}

int main(void)
{
  UNITY_BEGIN();
  RUN_TEST(test_get_greeting);
  RUN_TEST(test_pcap_open_both_orders);
  RUN_TEST(test_pcap_open_errors);
  RUN_TEST(test_pcap_next);
  RUN_TEST(test_pcap_next_errors);
  RUN_TEST(test_pcap_strerror);
  RUN_TEST(test_parse_eth);
  RUN_TEST(test_parse_arp);
  RUN_TEST(test_parse_ipv4);
  RUN_TEST(test_parse_tcp);
  RUN_TEST(test_parse_udp);
  RUN_TEST(test_inet_checksum);
  RUN_TEST(test_l4_checksum);
  RUN_TEST(test_formatters);
  RUN_TEST(test_flow_table);
  RUN_TEST(test_decode_ethernet);
  RUN_TEST(test_decode_arp);
  RUN_TEST(test_decode_ipv4_malformed);
  RUN_TEST(test_decode_ipv4_other);
  RUN_TEST(test_decode_tcp);
  RUN_TEST(test_decode_tcp_padding_and_snaplen);
  RUN_TEST(test_decode_tcp_malformed);
  RUN_TEST(test_decode_udp);
  RUN_TEST(test_decode_udp_malformed);
  RUN_TEST(test_run_capture_report);
  RUN_TEST(test_run_capture_empty_and_negative_time);
  RUN_TEST(test_run_capture_errors);
  return UNITY_END();
}

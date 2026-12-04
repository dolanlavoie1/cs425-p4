#include "lab.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ===================== Layer 1 ===================== */

static uint32_t rd32(const uint8_t *p, int big)
{
  if (big) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
  }
  return ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16) | ((uint32_t)p[1] << 8) | p[0];
}

static uint16_t rd16(const uint8_t *p, int big)
{
  if (big) {
    return (uint16_t)((p[0] << 8) | p[1]);
  }
  return (uint16_t)((p[1] << 8) | p[0]);
}

static uint16_t be16(const uint8_t *p) { return rd16(p, 1); }
static uint32_t be32(const uint8_t *p) { return rd32(p, 1); }

pcap_status pcap_open(pcap_reader *r, const uint8_t *data, size_t len)
{
  r->data = data;
  r->len = len;
  r->pos = 0;
  r->big_endian = 0;
  r->snaplen = 0;
  if (len < 4) {
    return PCAP_ERR_SHORT;
  }
  if (data[0] == 0x0a && data[1] == 0x0d && data[2] == 0x0d && data[3] == 0x0a) {
    return PCAP_ERR_PCAPNG;
  }
  if (rd32(data, 0) == 0xa1b2c3d4u) {
    r->big_endian = 0;
  } else if (rd32(data, 1) == 0xa1b2c3d4u) {
    r->big_endian = 1;
  } else {
    return len < 24 ? PCAP_ERR_SHORT : PCAP_ERR_MAGIC;
  }
  if (len < 24) {
    return PCAP_ERR_SHORT;
  }
  if (rd16(data + 4, r->big_endian) != 2) {
    return PCAP_ERR_VERSION;
  }
  if (rd32(data + 20, r->big_endian) != 1) {
    return PCAP_ERR_LINKTYPE;
  }
  r->snaplen = rd32(data + 16, r->big_endian);
  r->pos = 24;
  return PCAP_OK;
}

pcap_status pcap_next(pcap_reader *r, pcap_record *rec, int *done)
{
  *done = 0;
  size_t left = r->len - r->pos;
  if (left == 0) {
    *done = 1;
    return PCAP_OK;
  }
  if (left < 16) {
    return PCAP_ERR_RECHDR;
  }
  const uint8_t *h = r->data + r->pos;
  rec->ts_sec = rd32(h, r->big_endian);
  rec->ts_usec = rd32(h + 4, r->big_endian);
  rec->caplen = rd32(h + 8, r->big_endian);
  rec->origlen = rd32(h + 12, r->big_endian);
  if (rec->caplen > left - 16) {
    return PCAP_ERR_RECDATA;
  }
  if (rec->caplen > rec->origlen) {
    return PCAP_ERR_CAPLEN;
  }
  rec->frame = h + 16;
  r->pos += 16 + (size_t)rec->caplen;
  return PCAP_OK;
}

const char *pcap_strerror(pcap_status s)
{
  switch (s) {
  case PCAP_OK: return "ok";
  case PCAP_ERR_SHORT: return "file is shorter than the pcap file header";
  case PCAP_ERR_PCAPNG: return "this is a pcapng file, not a pcap file (save as pcap)";
  case PCAP_ERR_MAGIC: return "bad magic number, not a pcap file";
  case PCAP_ERR_VERSION: return "unsupported pcap major version";
  case PCAP_ERR_LINKTYPE: return "link type is not Ethernet";
  case PCAP_ERR_RECHDR: return "record header runs past the end of the file";
  case PCAP_ERR_RECDATA: return "record data runs past the end of the file";
  case PCAP_ERR_CAPLEN: return "record captured length exceeds original length";
  default: return "unknown error";
  }
}

/* ===================== Layer 2 ===================== */

parse_status parse_eth(const uint8_t *p, size_t len, eth_hdr *out)
{
  if (len < 14) {
    return PARSE_SHORT;
  }
  memcpy(out->dst, p, 6);
  memcpy(out->src, p + 6, 6);
  out->type = be16(p + 12);
  return PARSE_OK;
}

parse_status parse_arp(const uint8_t *p, size_t len, arp_pkt *out)
{
  if (len < 28) {
    return PARSE_SHORT;
  }
  out->htype = be16(p);
  out->ptype = be16(p + 2);
  out->hlen = p[4];
  out->plen = p[5];
  out->op = be16(p + 6);
  memcpy(out->sha, p + 8, 6);
  memcpy(out->spa, p + 14, 4);
  memcpy(out->tha, p + 18, 6);
  memcpy(out->tpa, p + 24, 4);
  if (out->htype != 1 || out->ptype != 0x0800 || out->hlen != 6 || out->plen != 4) {
    return PARSE_BAD;
  }
  return PARSE_OK;
}

parse_status parse_ipv4(const uint8_t *p, size_t len, int truncated, ipv4_hdr *out)
{
  if (len < 20) {
    return PARSE_SHORT;
  }
  if ((p[0] >> 4) != 4) {
    return PARSE_BAD;
  }
  out->ihl = p[0] & 0x0f;
  if (out->ihl < 5 || (size_t)out->ihl * 4 > len) {
    return PARSE_BAD;
  }
  out->total_len = be16(p + 2);
  if (out->total_len < (size_t)out->ihl * 4) {
    return PARSE_BAD;
  }
  if (out->total_len > len && !truncated) {
    return PARSE_BAD;
  }
  out->frag = be16(p + 6);
  out->proto = p[9];
  memcpy(out->src, p + 12, 4);
  memcpy(out->dst, p + 16, 4);
  out->hdr_cksum_ok = inet_checksum(p, (size_t)out->ihl * 4) == 0;
  return PARSE_OK;
}

parse_status parse_tcp(const uint8_t *p, size_t len, tcp_hdr *out)
{
  if (len < 20) {
    return PARSE_SHORT;
  }
  out->hlen = (uint8_t)((p[12] >> 4) * 4);
  if (out->hlen < 20 || out->hlen > len) {
    return PARSE_BAD;
  }
  out->sport = be16(p);
  out->dport = be16(p + 2);
  out->seq = be32(p + 4);
  out->ack = be32(p + 8);
  out->flags = p[13];
  out->win = be16(p + 14);
  out->cksum = be16(p + 16);
  return PARSE_OK;
}

parse_status parse_udp(const uint8_t *p, size_t len, udp_hdr *out)
{
  if (len < 8) {
    return PARSE_SHORT;
  }
  out->sport = be16(p);
  out->dport = be16(p + 2);
  out->length = be16(p + 4);
  out->cksum = be16(p + 6);
  if (out->length < 8) {
    return PARSE_BAD;
  }
  return PARSE_OK;
}

static uint32_t sum_words(uint32_t sum, const uint8_t *p, size_t len)
{
  size_t i;
  for (i = 0; i + 1 < len; i += 2) {
    sum += (uint32_t)((p[i] << 8) | p[i + 1]);
  }
  if (i < len) {
    sum += (uint32_t)(p[i] << 8);
  }
  return sum;
}

static uint16_t fold(uint32_t sum)
{
  while (sum >> 16) {
    sum = (sum & 0xffff) + (sum >> 16);
  }
  return (uint16_t)~sum;
}

uint16_t inet_checksum(const uint8_t *p, size_t len)
{
  return fold(sum_words(0, p, len));
}

uint16_t l4_checksum(const uint8_t src[4], const uint8_t dst[4], uint8_t proto,
                     const uint8_t *seg, size_t seg_len)
{
  uint32_t sum = 0;
  sum = sum_words(sum, src, 4);
  sum = sum_words(sum, dst, 4);
  sum += proto;
  sum += (uint32_t)(seg_len & 0xffff);
  sum = sum_words(sum, seg, seg_len);
  return fold(sum);
}

void fmt_mac(const uint8_t mac[6], char *buf, size_t n)
{
  snprintf(buf, n, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void fmt_ip(const uint8_t ip[4], char *buf, size_t n)
{
  snprintf(buf, n, "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
}

void fmt_tcp_flags(uint8_t flags, char *buf, size_t n)
{
  static const char letters[] = "FSRPUEW";
  static const uint8_t bits[] = {0x01, 0x02, 0x04, 0x08, 0x20, 0x40, 0x80};
  char tmp[16];
  size_t k = 0;
  for (size_t i = 0; i < sizeof bits; i++) {
    if (flags & bits[i]) {
      tmp[k++] = letters[i];
    }
  }
  if (flags & 0x10) {
    tmp[k++] = '.';
  }
  if (k == 0) {
    snprintf(buf, n, "none");
    return;
  }
  tmp[k] = '\0';
  snprintf(buf, n, "%s", tmp);
}

/* ===================== Layer 3 ===================== */

void flow_table_init(flow_table *t)
{
  t->items = NULL;
  t->count = 0;
  t->cap = 0;
}

void flow_table_free(flow_table *t)
{
  free(t->items);
  flow_table_init(t);
}

static int same_dir(const flow_key *a, const flow_key *b)
{
  return a->sport == b->sport && a->dport == b->dport &&
         memcmp(a->src, b->src, 4) == 0 && memcmp(a->dst, b->dst, 4) == 0;
}

static int reverse_dir(const flow_key *a, const flow_key *b)
{
  return a->sport == b->dport && a->dport == b->sport &&
         memcmp(a->src, b->dst, 4) == 0 && memcmp(a->dst, b->src, 4) == 0;
}

int flow_table_add(flow_table *t, const flow_key *k, uint32_t origlen)
{
  for (size_t i = 0; i < t->count; i++) {
    flow *f = &t->items[i];
    if (f->key.proto == k->proto && (same_dir(&f->key, k) || reverse_dir(&f->key, k))) {
      f->packets++;
      f->bytes += origlen;
      return 0;
    }
  }
  if (t->count == t->cap) {
    size_t ncap = t->cap ? t->cap * 2 : 8;
    flow *n = realloc(t->items, ncap * sizeof *n);
    if (n == NULL) // GCOVR_EXCL_START
    {
      return -1;
    } // GCOVR_EXCL_STOP
    t->items = n;
    t->cap = ncap;
  }
  flow *f = &t->items[t->count++];
  f->key = *k;
  f->packets = 1;
  f->bytes = origlen;
  return 0;
}

void print_flows(const flow_table *t, FILE *out)
{
  for (size_t i = 0; i < t->count; i++) {
    const flow *f = &t->items[i];
    char a[16], b[16];
    fmt_ip(f->key.src, a, sizeof a);
    fmt_ip(f->key.dst, b, sizeof b);
    fprintf(out, "%s %s:%u <> %s:%u packets=%lu bytes=%llu\n",
            f->key.proto == 6 ? "TCP" : "UDP", a, f->key.sport, b, f->key.dport,
            f->packets, f->bytes);
  }
}

void decode_frame(const uint8_t *p, size_t caplen, uint32_t origlen,
                  char *buf, size_t n, flow_key *key)
{
  eth_hdr eth;
  key->valid = 0;
  if (parse_eth(p, caplen, &eth) != PARSE_OK) {
    snprintf(buf, n, "malformed Ethernet");
    return;
  }
  const uint8_t *l3 = p + 14;
  size_t l3len = caplen - 14;

  if (eth.type == 0x0806) {
    arp_pkt arp;
    char a[18], b[16];
    if (parse_arp(l3, l3len, &arp) != PARSE_OK) {
      snprintf(buf, n, "malformed ARP");
    } else if (arp.op == 1) {
      fmt_ip(arp.tpa, a, sizeof a);
      fmt_ip(arp.spa, b, sizeof b);
      snprintf(buf, n, "ARP request who-has %s tell %s", a, b);
    } else if (arp.op == 2) {
      fmt_ip(arp.spa, b, sizeof b);
      fmt_mac(arp.sha, a, sizeof a);
      snprintf(buf, n, "ARP reply %s is-at %s", b, a);
    } else {
      snprintf(buf, n, "ARP op=%u", arp.op);
    }
    return;
  }
  if (eth.type != 0x0800) {
    snprintf(buf, n, "Ethernet type=0x%04x", eth.type);
    return;
  }

  ipv4_hdr ip;
  if (parse_ipv4(l3, l3len, caplen < origlen, &ip) != PARSE_OK) {
    snprintf(buf, n, "malformed IPv4");
    return;
  }
  char s[16], d[16];
  fmt_ip(ip.src, s, sizeof s);
  fmt_ip(ip.dst, d, sizeof d);
  if (!ip.hdr_cksum_ok) {
    snprintf(buf, n, "IPv4 %s > %s proto=%u bad-header-cksum", s, d, ip.proto);
    return;
  }
  if ((ip.frag & 0x3fff) != 0) { /* MF flag or fragment offset (DF and reserved bit ignored) */
    snprintf(buf, n, "IPv4 %s > %s proto=%u fragment", s, d, ip.proto);
    return;
  }
  if (ip.proto != 6 && ip.proto != 17) {
    snprintf(buf, n, "IPv4 %s > %s proto=%u", s, d, ip.proto);
    return;
  }

  size_t hl = (size_t)ip.ihl * 4;
  size_t declared = ip.total_len - hl;           /* transport bytes per the header */
  size_t have = l3len - hl;                      /* captured bytes after IP header */
  if (have > declared) {
    have = declared;                             /* drop Ethernet padding */
  }
  const uint8_t *seg = l3 + hl;
  char cks[8];

  if (ip.proto == 6) {
    tcp_hdr t;
    if (parse_tcp(seg, have, &t) != PARSE_OK) {
      snprintf(buf, n, "malformed TCP");
      return;
    }
    if (have < declared) {
      snprintf(cks, sizeof cks, "partial");
    } else {
      snprintf(cks, sizeof cks, "%s", l4_checksum(ip.src, ip.dst, 6, seg, declared) == 0 ? "ok" : "bad");
    }
    char fl[16];
    fmt_tcp_flags(t.flags, fl, sizeof fl);
    snprintf(buf, n, "TCP %s:%u > %s:%u [%s] seq=%lu ack=%lu win=%u len=%zu cksum=%s",
             s, t.sport, d, t.dport, fl, (unsigned long)t.seq, (unsigned long)t.ack,
             t.win, declared - t.hlen, cks);
    key->sport = t.sport;
    key->dport = t.dport;
  } else {
    udp_hdr u;
    if (parse_udp(seg, have, &u) != PARSE_OK || u.length > declared) {
      snprintf(buf, n, "malformed UDP");
      return;
    }
    if (u.cksum == 0) {
      snprintf(cks, sizeof cks, "none");
    } else if (have < u.length) {
      snprintf(cks, sizeof cks, "partial");
    } else {
      snprintf(cks, sizeof cks, "%s", l4_checksum(ip.src, ip.dst, 17, seg, u.length) == 0 ? "ok" : "bad");
    }
    snprintf(buf, n, "UDP %s:%u > %s:%u len=%u cksum=%s", s, u.sport, d, u.dport, u.length - 8, cks);
    key->sport = u.sport;
    key->dport = u.dport;
  }
  key->valid = 1;
  key->proto = ip.proto;
  memcpy(key->src, ip.src, 4);
  memcpy(key->dst, ip.dst, 4);
}

int run_capture(const uint8_t *data, size_t len, int summary_only, FILE *out, FILE *err)
{
  pcap_reader r;
  pcap_record rec;
  flow_table t;
  unsigned long frame = 0;
  int64_t first = 0;
  int rc = 0;

  pcap_status st = pcap_open(&r, data, len);
  if (st != PCAP_OK) {
    fprintf(err, "myapp: %s\n", pcap_strerror(st));
    return 2;
  }
  flow_table_init(&t);
  for (;;) {
    int done;
    st = pcap_next(&r, &rec, &done);
    if (st != PCAP_OK) {
      fprintf(err, "myapp: frame %lu: %s\n", frame + 1, pcap_strerror(st));
      rc = 2;
      break;
    }
    if (done) {
      break;
    }
    frame++;
    int64_t ts = (int64_t)rec.ts_sec * 1000000 + (int64_t)rec.ts_usec;
    if (frame == 1) {
      first = ts;
    }
    char line[256];
    flow_key key;
    decode_frame(rec.frame, rec.caplen, rec.origlen, line, sizeof line, &key);
    if (key.valid && flow_table_add(&t, &key, rec.origlen) != 0) // GCOVR_EXCL_START
    {
      fprintf(err, "myapp: out of memory\n");
      rc = 2;
      break;
    } // GCOVR_EXCL_STOP
    if (!summary_only) {
      int64_t d = ts - first;
      const char *sign = d < 0 ? "-" : "";
      if (d < 0) {
        d = -d;
      }
      fprintf(out, "%lu %s%lld.%06lld %s\n", frame, sign, (long long)(d / 1000000),
              (long long)(d % 1000000), line);
    }
  }
  if (rc == 0) {
    if (!summary_only) {
      fputc('\n', out);
    }
    print_flows(&t, out);
  }
  flow_table_free(&t);
  return rc;
}

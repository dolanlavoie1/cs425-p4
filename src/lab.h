#ifndef LAB_H
#define LAB_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* ===================== Layer 1: pcap reader (memory only) ===================== */

typedef enum {
  PCAP_OK = 0,
  PCAP_ERR_SHORT,    /* shorter than the 24 byte file header */
  PCAP_ERR_PCAPNG,   /* pcapng file */
  PCAP_ERR_MAGIC,    /* not a pcap file */
  PCAP_ERR_VERSION,  /* major version is not 2 */
  PCAP_ERR_LINKTYPE, /* link type is not Ethernet */
  PCAP_ERR_RECHDR,   /* record header runs past end of file */
  PCAP_ERR_RECDATA,  /* record data runs past end of file */
  PCAP_ERR_CAPLEN    /* captured length exceeds original length */
} pcap_status;

typedef struct {
  const uint8_t *data;
  size_t len;
  size_t pos;
  int big_endian;
  uint32_t snaplen;
} pcap_reader;

typedef struct {
  uint32_t ts_sec;
  uint32_t ts_usec;
  uint32_t caplen;
  uint32_t origlen;
  const uint8_t *frame; /* points into the capture, caplen bytes */
} pcap_record;

/** Validate the file header of an in-memory capture. */
pcap_status pcap_open(pcap_reader *r, const uint8_t *data, size_t len);
/** Next record: returns PCAP_OK with *rec filled, or PCAP_ERR_*. Sets *done=1 at clean end. */
pcap_status pcap_next(pcap_reader *r, pcap_record *rec, int *done);
/** Human readable text for a status. */
const char *pcap_strerror(pcap_status s);

/* ===================== Layer 2: header parsers (no I/O, no allocation) ===================== */

typedef enum { PARSE_OK = 0, PARSE_SHORT, PARSE_BAD } parse_status;

typedef struct {
  uint8_t dst[6];
  uint8_t src[6];
  uint16_t type;
} eth_hdr;

typedef struct {
  uint16_t htype, ptype;
  uint8_t hlen, plen;
  uint16_t op;
  uint8_t sha[6], spa[4], tha[6], tpa[4];
} arp_pkt;

typedef struct {
  uint8_t ihl; /* in 32-bit words */
  uint16_t total_len;
  uint16_t frag; /* flags and fragment offset field, raw */
  uint8_t proto;
  uint8_t src[4], dst[4];
  int hdr_cksum_ok;
} ipv4_hdr;

typedef struct {
  uint16_t sport, dport;
  uint32_t seq, ack;
  uint8_t hlen; /* bytes */
  uint8_t flags;
  uint16_t win, cksum;
} tcp_hdr;

typedef struct {
  uint16_t sport, dport, length, cksum;
} udp_hdr;

parse_status parse_eth(const uint8_t *p, size_t len, eth_hdr *out);
parse_status parse_arp(const uint8_t *p, size_t len, arp_pkt *out);
/** truncated: the frame was cut short by the snaplen. */
parse_status parse_ipv4(const uint8_t *p, size_t len, int truncated, ipv4_hdr *out);
parse_status parse_tcp(const uint8_t *p, size_t len, tcp_hdr *out);
parse_status parse_udp(const uint8_t *p, size_t len, udp_hdr *out);

/** Internet checksum of a buffer (ones' complement of the folded sum). Verifies when result is 0. */
uint16_t inet_checksum(const uint8_t *p, size_t len);
/** Checksum over the IPv4 pseudo header plus segment. Result 0 means the segment verifies. */
uint16_t l4_checksum(const uint8_t src[4], const uint8_t dst[4], uint8_t proto,
                     const uint8_t *seg, size_t seg_len);

/** Formatters write a NUL terminated string into buf of size n. */
void fmt_mac(const uint8_t mac[6], char *buf, size_t n);
void fmt_ip(const uint8_t ip[4], char *buf, size_t n);
void fmt_tcp_flags(uint8_t flags, char *buf, size_t n);

/* ===================== Layer 3: decoding and reporting ===================== */

typedef struct {
  int valid; /* set when the frame produced a TCP or UDP line */
  uint8_t proto;
  uint8_t src[4], dst[4];
  uint16_t sport, dport;
} flow_key;

typedef struct {
  flow_key key; /* side A is the source of the first packet */
  unsigned long packets;
  unsigned long long bytes;
} flow;

typedef struct {
  flow *items;
  size_t count, cap;
} flow_table;

void flow_table_init(flow_table *t);
void flow_table_free(flow_table *t);
/** Record a packet; returns 0 on success, -1 on allocation failure. */
int flow_table_add(flow_table *t, const flow_key *k, uint32_t origlen);

/** Describe one frame in buf. Fills *key when the frame is TCP or UDP. */
void decode_frame(const uint8_t *p, size_t caplen, uint32_t origlen,
                  char *buf, size_t n, flow_key *key);

void print_flows(const flow_table *t, FILE *out);

/** Run a whole in-memory capture, write the report to out.
 *  Returns 0 on success, 2 on a bad capture (message written to err). */
int run_capture(const uint8_t *data, size_t len, int summary_only, FILE *out, FILE *err);

#endif // LAB_H

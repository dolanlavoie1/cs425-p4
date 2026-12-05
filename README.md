# Project 4

- Name: Dolan Lavoie
- Email: dolanlavoie@u.boisestate.edu
- Class: CS425-001

## Known Bugs or Issues

None

## Experience

It was surprisingly easy once again to make the program itself when using ai to do it because it was able to make the entire thing first try, and I couldn't find any issues. It even was able to make good tests first try, which is something I have found that it seems to struggle with in the past. Usually it either doesn't get 100% coverage first try, or it excludes way too much to do so. However, here it got 100% first try with only 10 excluded lines. Most of my time in this project was spent analyzing the packets themselves, and I always find it neat to get to examine actual packet contents, so that was fun to do. 

## Design

The code is split into three layers in `src/lab.h` and `src/lab.c`, and every function that reads bytes takes a pointer and a length and never looks past it. The pcap reader (`pcap_open`, `pcap_next`) works on a capture already in memory, picks the byte order from the magic number, and checks that each record fits inside the buffer, so it never touches a file. The header parsers (`parse_eth`, `parse_arp`, `parse_ipv4`, `parse_tcp`, `parse_udp`) each fill a struct and report whether the header is OK, too short, or illegal, and the same layer holds the Internet checksum and the address and flag formatters, with no I/O or allocation. The decoding layer (`decode_frame`, the flow table, and `run_capture`) walks one frame down the stack using the parsers and writes the report to a `FILE *`, which lets the tests read the output back from a `tmpfile()`. `main.c` only reads the file into memory, parses the options with `getopt`, and calls `run_capture`.

## Wireshark

For frame 15, Wireshark says that it is a packet going from 64.233.169.105:80 to 68.85.2.101:49152 and that the checksum is bad, which matches with my parser. It also says the sequence number is 2215467234, the ack number is 3127851098, the window is 1050, and the payload is 1460 bytes. All of these numbers match with my parser. 

There were never any disagreements between Wireshark and my own parser. The only thing that differed was the order that the conversations were listed in, but the data of each conversation matched. 

| Flow | My packets | My bytes | Wireshark packets | Wireshark bytes |
|------|-----------:|---------:|------------------:|----------------:|
| UDP 0.0.0.0:68 <> 255.255.255.255:67 | 2 | 684 | 2 | 684 |
| UDP 68.85.2.1:67 <> 255.255.255.255:68 | 2 | 684 | 2 | 684 |
| UDP 68.85.2.101:51334 <> 68.87.71.226:53 | 2 | 164 | 2 | 164 |
| TCP 68.85.2.101:49152 <> 64.233.169.105:80 | 13 | 4403 | 13 | 4403 |
| UDP 68.85.2.101:41337 <> 64.233.169.105:33434 | 1 | 82 | 1 | 82 |

Why do the first DHCP messages come from 0.0.0.0 and go to 255.255.255.255? <br>
The laptop has no IP address yet, so it uses 0.0.0.0 as its source, and it does not know where the DHCP server is, so it sends to the broadcast address 255.255.255.255 (frames 1 and 3). 

The ARP request is 42 bytes and the reply is 60. Why?<br>
The request is 14 bytes of Ethernet header plus 28 bytes of ARP, which is 42. The laptop sent it, and the capture was taken before the network card padded the frame to the 60 byte minimum. The reply (frame 7) was received, so it already carried 18 bytes of padding.

Which frame has a bad checksum, and what did TCP do about it? Name the frames.<br>
Frame 15 has a bad checksum, so the laptop discarded it and never acknowledged its data. Frame 16 arrived after the gap, so the laptop sent a duplicate ACK for the same sequence number in frame 17. The server retransmitted the lost 1460 bytes in frame 18 with a good checksum, and frame 19 acknowledged everything.

What is frame 24, and what made the router send it?<br>
Frame 24 is an ICMP time exceeded message from the router at 68.85.2.1. It answers the UDP probe in frame 23, which was sent with a TTL of 1, so the router decremented the TTL to 0, dropped the packet, and reported back.

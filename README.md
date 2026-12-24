# DNS Lookup

A command line DNS client in C++ using Winsock. It builds the DNS query by hand, sends it over UDP and parses the raw reply without any DNS library.

## Features

- Forward lookups for hostnames (type A) and reverse lookups for IPs (type PTR through in-addr.arpa)
- Up to 3 attempts with a 10 second timeout each
- Checks the TXID and the Rcode of the reply
- Parses the question, answer, authority and additional sections
- Prints A, NS, CNAME and PTR records
- Handles compressed names and rejects malformed replies, such as jump loops, jumps into the header or past the end of the packet, and truncated records

## Building

Open `dns_lookup.sln` in Visual Studio and build for x64, or run:

```
msbuild dns_lookup.sln /p:Configuration=Release /p:Platform=x64
```

## Usage

```
dns_lookup.exe <hostname or ip> <dns server ip>
```

Example:

```
> dns_lookup.exe 8.8.8.8 8.8.8.8
Lookup  : 8.8.8.8
Query   : 8.8.8.8.in-addr.arpa, type 12, TXID 0x18A9
Server  : 8.8.8.8
********************************
Attempt 0 with 38 bytes... response in 13 ms with 62 bytes
  TXID 0x18A9, flags 0x8180, questions 1, answers 1, authority 0, additional 0
  succeeded with Rcode = 0
  ------------ [questions] ----------
        8.8.8.8.in-addr.arpa type 12 class 1
  ------------ [answers] ------------
        8.8.8.8.in-addr.arpa PTR dns.google TTL = 15434
```

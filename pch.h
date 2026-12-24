/* Peter Vo
 * CSCE 612
 * Fall 2026
 */

#define _CRT_SECURE_NO_WARNINGS	
#define _WINSOCK_DEPRECATED_NO_WARNINGS
#pragma comment(lib, "ws2_32.lib")

#ifndef PCH_H
#define PCH_H

#include <stdio.h>
#include <winsock2.h>
#include <time.h>
#include <windows.h>
#include <string>

#define MAX_DNS_SIZE 512 // max size for dns packets
#define MAX_ATTEMPTS 3 // retry at most 3 times allowed
#define TIMEOUT_VALUE 10 // max time per conenction attempt
#define MAX_HOST_LEN		256

/* DNS query types */
#define DNS_A 1 /* name -> IP */
#define DNS_NS 2 /* name server */
#define DNS_CNAME 5 /* canonical name */
#define DNS_PTR 12 /* IP -> name */
#define DNS_HINFO 13 /* host info/SOA */
#define DNS_MX 15 /* mail exchange */
#define DNS_AXFR 252 /* request for zone transfer */
#define DNS_ANY 255 /* all records */

/* query classes */
#define DNS_INET 1

/* flags */
#define DNS_QUERY (0 << 15) /* 0 = query; 1 = response */
#define DNS_RESPONSE (1 << 15)
#define DNS_STDQUERY (0 << 11) /* opcode - 4 bits */
#define DNS_AA (1 << 10) /* authoritative answer */
#define DNS_TC (1 << 9) /* truncated */
#define DNS_RD (1 << 8) /* recursion desired */
#define DNS_RA (1 << 7) /* recursion available */

/* result codes */
#define DNS_OK 0 /* success */
#define DNS_FORMAT 1 /* format error (unable to interpret) */
#define DNS_SERVERFAIL 2 /* can't find authority nameserver */
#define DNS_ERROR 3 /* no DNS entry */
#define DNS_NOTIMPL 4 /* not implemented */
#define DNS_REFUSED 5 /* server refused the query */

/*header structs*/
#pragma pack(push,1) // sets struct padding/alignment to 1 byte 
// class for the dns question's header, 4 bytes
class query_header {
public:
    USHORT q_type;
    USHORT q_class;
}; 

// class for dns fixed header, 12 bytes
class fixed_dns_header {
public:
    USHORT id;
    USHORT flags;
    USHORT questions;
    USHORT answers;
    USHORT authority;
    USHORT additional;
};

// class for the dns answer's header, 10 bytes
class dns_answer_header {
public:
    USHORT a_type;
    USHORT a_class;
    u_int a_ttl;
    USHORT a_length;
};
#pragma pack(pop) // restores old packing

#endif //PCH_H

/* Peter Vo
 * CSCE 612
 * Fall 2026
 */
#include "pch.h"

// build the question for the dns packet buffer, return the question size
int make_dns_question(char* buf, const char* host) {
	int cur_pos = 0;
	int label_len;
	const char* ptr = host;
	while (true) {
		if (*ptr == '\0') {
			buf[cur_pos++] = 0;
			break;
		}
		const char* label_ptr = ptr;
		label_len = strcspn(label_ptr, ".");
		if ((label_len > 63) || (label_len == 0)) {
			printf("Invalid label: label must be 63 bytes or shorter and seperated by exactly one period \'.\'\n");
			return -1;
		}
		ptr = ptr + label_len;
		buf[cur_pos++] = label_len;
		memcpy(buf + cur_pos, label_ptr, label_len);
		cur_pos = cur_pos + label_len;
		if (*ptr == '.') {
			ptr = ptr + 1;
		}
	}
	return cur_pos;
}

bool dns_lookup(const char* target, const char * dns_server) {
	DWORD ret = inet_addr(target);
	char query_name[MAX_HOST_LEN];
	int type;
	if (ret != INADDR_NONE) { // target is numerical IP, do reverse lookup, type 12
		unsigned char* buf = (unsigned char*) &ret;
		sprintf((char*)query_name,"%u.%u.%u.%u.in-addr.arpa", buf[3], buf[2], buf[1], buf[0]);
		type = DNS_PTR;
	}
	else { // target is a hostname, do foward lookup, type 1
		if (strlen(target) >= MAX_HOST_LEN) {
			printf("Hostname exceeds maximum hostname length 256 bytes\n");
			return false;
		}
		strcpy(query_name, target);
		type = DNS_A;
	}
	USHORT txid = (USHORT) rand();
	printf("Lookup  : %s\n", target);
	printf("Query   : %s, type %d, TXID 0x%.4X\n", query_name, type, txid);
	printf("Server  : %s\n", dns_server);
	printf("********************************\n");

	char packet_buf[MAX_DNS_SIZE];
	//query name needs additional 2 bytes for [0] at bottom and [len of first domain] in front
	unsigned int pkt_size = sizeof(fixed_dns_header) + strlen(query_name) + 2  + sizeof(query_header);
	query_header* qh = (query_header*)(packet_buf + pkt_size - sizeof(query_header));

	// fixed dns header fields initializations 
	fixed_dns_header* fdh = (fixed_dns_header*) packet_buf;
	fdh->id = htons(txid);
	fdh->flags = htons(DNS_QUERY | DNS_RD | DNS_STDQUERY);
	fdh->questions = htons(1);
	fdh->answers = htons(0);
	fdh->authority = htons(0);
	fdh->additional = htons(0);

	// query header fields initializations
	qh->q_type = htons(type);
	qh->q_class = htons(DNS_INET);
	int q_ret = make_dns_question((char *)(fdh + 1), query_name);
	if (q_ret == -1) {
		return false;
	}
	return true;
}

int main(int argc, char* argv[]) {
	if (argc != 3) {
		printf("Failed to run. Usage: dns_lookup.exe <hostname or ip> <dns server ip>\n");
		return 1;
	}

	// Start Winsock
	WSADATA wsa_data;
	if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
		printf("Failed to initialzie Winsock\n");
		exit(1);
	}
	// use current time as seed to increase randomness of TXID
	srand((unsigned) time(NULL));

	// Do DNS lookup with the lookup target and DNS server IP
	dns_lookup(argv[1], argv[2]);

	WSACleanup();
	return 0;
}

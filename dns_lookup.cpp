/* Peter Vo
 * CSCE 612
 * Fall 2026
 */
#include "pch.h"

// parse uncompressed and compressed dns names
// return false if the name is invalid, otherwiser return true
bool parse_name(unsigned char* buf, int buf_len, int pos, char* out, int* next_pos) {
	bool visited[MAX_DNS_SIZE] = { false };	// jump targets already visited, for loop detection
	bool jumped = false;
	int out_len = 0;

	// fail if name starts past the end of the packet
	if (pos >= buf_len) {
		printf("  ++ invalid record: truncated name\n");
		return false;
	}
	visited[pos] = true;

	while (true) {
		// fail if the packket ends before the 0 byte
		if (pos >= buf_len) {
			printf("  ++ invalid record: truncated name\n");
			return false;
		}
		unsigned char len = buf[pos];

		// compression pointer, offset is the lower 14 bits
		if (len >= 0xC0) {
			// fail fi the pointer is missing second byte
			if (pos + 1 >= buf_len) {
				printf("  ++ invalid record: truncated jump offset\n");
				return false;
			}
			int offset = ((len & 0x3F) << 8) | buf[pos + 1];
			// fail if name jump into fixed dns header
			if (offset < (int)sizeof(fixed_dns_header)) {
				printf("  ++ invalid record: jump into fixed DNS header\n");
				return false;
			}
			// fail if name jump beyond packet boundary
			if (offset >= buf_len) {
				printf("  ++ invalid record: jump beyond packet boundary\n");
				return false;
			}
			// fail with jump loop if  name is already visited
			if (visited[offset]) {
				printf("  ++ invalid record: jump loop\n");
				return false;
			}
			visited[offset] = true;

			// record resumes after the first pointer
			if (!jumped) {
				*next_pos = pos + 2;
				jumped = true;
			}
			pos = offset;
			continue;
		}

		if (len == 0) {
			if (!jumped) {
				*next_pos = pos + 1;
			}
			out[out_len] = '\0';
			return true;
		}

		// fail if label longer than the bytes left
		if (pos + 1 + len > buf_len) {
			printf("  ++ invalid record: truncated name\n");
			return false;
		}
		// fail if name exceeds max length
		if (out_len + len + 2 > MAX_HOST_LEN) {
			printf("  ++ invalid record: name exceeds maximum length\n");
			return false;
		}
		if (out_len > 0) {
			out[out_len++] = '.';
		}
		memcpy(out + out_len, buf + pos + 1, len);
		out_len += len;
		pos += 1 + len;
	}
}

// parse the questions or resource records of the dns response
// return false if the section is invalid, otherwise return true
bool parse_section(const char* header, bool is_question, unsigned char* buf, int buf_len, int count, int* pos) {
	// skip empty sections
	if (count == 0) {
		return true;
	}
	printf("%s\n", header);

	char name[MAX_HOST_LEN];
	char value[MAX_HOST_LEN];
	for (int i = 0; i < count; i++) {
		// fail if packet ends before count is reached
		if (*pos >= buf_len) {
			printf("  ++ invalid section: not enough records\n");
			return false;
		}
		if (!parse_name(buf, buf_len, *pos, name, pos)) {
			return false;
		}
		// parse questions
		if (is_question) {
			// fail if missing type and class
			if (*pos + (int)sizeof(query_header) > buf_len) {
				printf("  ++ invalid record: truncated question\n");
				return false;
			}
			query_header* qh = (query_header*)(buf + *pos);
			printf("        %s type %d class %d\n", name, ntohs(qh->q_type), ntohs(qh->q_class));
			*pos += (int)sizeof(query_header);
			continue;
		}
		// parse resource record
		// fail with truncated RR answer header if less than 10 bytes left
		if (*pos + (int)sizeof(dns_answer_header) > buf_len) {
			printf("  ++ invalid record: truncated RR answer header\n");
			return false;
		}
		dns_answer_header* dah = (dns_answer_header*)(buf + *pos);
		USHORT type = ntohs(dah->a_type);
		u_int ttl = ntohl(dah->a_ttl);
		int rd_len = ntohs(dah->a_length);
		*pos += (int)sizeof(dns_answer_header);
		// fail if RR value length goes beyond packet
		if (*pos + rd_len > buf_len) {
			printf("  ++ invalid record: RR value length stretches the answer beyond packet\n");
			return false;
		}
		// A record, 4 byte ip address
		if (type == DNS_A) {
			// fail if invalid A record length, must be 4 bytes
			if (rd_len != 4) {
				printf("  ++ invalid record: A record length is not 4 bytes\n");
				return false;
			}
			unsigned char* ip = buf + *pos;
			printf("        %s A %d.%d.%d.%d TTL = %u\n", name, ip[0], ip[1], ip[2], ip[3], ttl);
		}
		// NS, CNAME, PTR record, value is a dns name
		else if (type == DNS_NS || type == DNS_CNAME || type == DNS_PTR) {
			const char* type_name = (type == DNS_NS) ? "NS" : (type == DNS_CNAME) ? "CNAME" : "PTR";
			int value_end;
			if (!parse_name(buf, buf_len, *pos, value, &value_end)) {
				return false;
			}
			printf("        %s %s %s TTL = %u\n", name, type_name, value, ttl);
		}
		// skip other record types
		*pos += rd_len;
	}
	return true;
}

// parse the raw dns response
// return true if the response is valid, return false otherwise
bool parse_response(unsigned char* buf, int buf_len, USHORT txid) {
	// fail if packet smaller than fixed dns header
	if (buf_len < (int)sizeof(fixed_dns_header)) {
		printf("  ++ invalid reply: packet smaller than fixed DNS header\n");
		return false;
	}

	// read header fields in host byte order
	fixed_dns_header* fdh = (fixed_dns_header*)buf;
	USHORT id = ntohs(fdh->id);
	USHORT flags = ntohs(fdh->flags);
	USHORT n_questions = ntohs(fdh->questions);
	USHORT n_answers = ntohs(fdh->answers);
	USHORT n_authority = ntohs(fdh->authority);
	USHORT n_additional = ntohs(fdh->additional);

	printf("  TXID 0x%.4X, flags 0x%.4X, questions %d, answers %d, authority %d, additional %d\n",
		id, flags, n_questions, n_answers, n_authority, n_additional);

	// fail if TXID mismatch
	if (id != txid) {
		printf("  ++ invalid reply: TXID mismatch, sent 0x%.4X, received 0x%.4X\n", txid, id);
		return false;
	}
	//handle rcode by checking the low 4 bits of flags
	int rcode = flags & 0x000F;
	if (rcode != DNS_OK) {
		printf("  failed with Rcode = %d\n", rcode);
		return false;
	}
	printf("  succeeded with Rcode = %d\n", rcode);
	// parse questions, answers, authority, and additional in order
	int pos = sizeof(fixed_dns_header);
	return parse_section("  ------------ [questions] ----------", true, buf, buf_len, n_questions, &pos)
		&& parse_section("  ------------ [answers] ------------", false, buf, buf_len, n_answers, &pos)
		&& parse_section("  ------------ [authority] ----------", false, buf, buf_len, n_authority, &pos)
		&& parse_section("  ------------ [additional] ---------", false, buf, buf_len, n_additional, &pos);
}

// send the query and receive the reply; implment retransmission logic
// return true if there's a valid dns response
// return false if all send attempts fail or dns reponse is invalid
bool send_and_recv(SOCKET sock, struct sockaddr_in& remote, char* buf, int pkt_size, USHORT txid) {
	char resp_buf[MAX_DNS_SIZE];

	// only attempt to send the UDP for MAX_ATTEMPTS number of times
	for (int attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
		printf("Attempt %d with %d bytes... ", attempt, pkt_size);
		clock_t start = clock();

		if (sendto(sock, buf, pkt_size, 0, (struct sockaddr*)&remote, sizeof(remote)) == SOCKET_ERROR) {
			printf("socket error %d\n", WSAGetLastError());
			return false;
		}
		
		// initialize select params, set fd_set and socket timeout
		fd_set fd;
		FD_ZERO(&fd);
		FD_SET(sock, &fd);
		struct timeval timeout;
		timeout.tv_sec = TIMEOUT_VALUE;
		timeout.tv_usec = 0;
		int select_ret = select(0, &fd, NULL, NULL, &timeout);

		//retransmit if timeout
		if (select_ret == 0) {
			printf("timeout in %d ms\n", (int)((clock() - start) * 1000 / CLOCKS_PER_SEC));
			continue;
		}
		//fail if run into sokcet error
		if (select_ret == SOCKET_ERROR) {
			printf("socket error %d\n", WSAGetLastError());
			return false;
		}

		// receive the dns response, only one recevie needed for udp
		struct sockaddr_in response;
		int response_len = sizeof(response);
		int bytes = recvfrom(sock, resp_buf, MAX_DNS_SIZE, 0, (struct sockaddr*) &response, &response_len);
		if (bytes == SOCKET_ERROR) { // fail if recevei failed
			printf("socket error %d\n", WSAGetLastError());
			return false;
		}
		printf("response in %d ms with %d bytes\n", (int)((clock() - start) * 1000 / CLOCKS_PER_SEC), bytes);

		// reject packets not from the server
		if (response.sin_addr.s_addr != remote.sin_addr.s_addr || response.sin_port != remote.sin_port) {
			printf("  ++ invalid reply: response from unexpected address\n");
			return false;
		}
		// parse the dns response, return the validity of the parsed response
		return parse_response((unsigned char*)resp_buf, bytes, txid);
	}
	return false; //all attempts failed
}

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

	// open udp socket with protocol 0
	SOCKET sock = socket(AF_INET, SOCK_DGRAM, 0);
	if (sock == INVALID_SOCKET) {
		printf("Failed to establish socket with %d\n", WSAGetLastError());
		return false;
	}

	//bind a return port and local address to the socket
	struct sockaddr_in local;
	memset(&local, 0, sizeof(local));
	local.sin_family = AF_INET;
	local.sin_addr.s_addr = INADDR_ANY; // allow recevei on all system interfaces
	local.sin_port = htons(0); // let system choose free port 
	if (bind(sock, (struct sockaddr*) &local, sizeof(local)) == SOCKET_ERROR) {
		printf("Failed to bind socket with %d\n", WSAGetLastError());
		closesocket(sock);
		return false;
	}

	// address of the DNS server, port 53
	struct sockaddr_in remote;
	memset(&remote, 0, sizeof(remote));
	remote.sin_family = AF_INET;
	remote.sin_addr.s_addr = inet_addr(dns_server); //server ip
	remote.sin_port = htons(53); // dns port on srever
	
	bool resp = send_and_recv(sock, remote, packet_buf, pkt_size, txid);
	closesocket(sock);
	return resp;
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

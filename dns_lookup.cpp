/* Peter Vo
 * CSCE 612
 * Fall 2026
 */
#include "pch.h"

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

	WSACleanup();
	return 0;
}
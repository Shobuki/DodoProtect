#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

int main(void)
{
	const char *command = GetCommandLineA();
	const char *log_path = getenv("GPOC_SCRIPT_COMMAND_LOG");
	if (log_path) {
		FILE *log = fopen(log_path, "ab");
		if (log) {
			fprintf(log, "%s\r\n", command);
			fclose(log);
		}
	}

	if (strstr(command, "route print")) {
		fputs("IPv4 Route Table\n0.0.0.0 0.0.0.0 192.0.2.1\n", stdout);
	} else if (strstr(command, "netsh interface ipv6 show route")) {
		fputs("IPv6 Route Table\n::/0 12 fe80::1\n", stdout);
	} else if (strstr(command, "netsh interface ipv4 add dnsservers")) {
		fputs("SIMULATED_DNS_COMMAND_FAILURE\n", stdout);
		return 1;
	}

	return 0;
}

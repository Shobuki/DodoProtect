/* Exercise the production Windows script launcher without changing networking. */
#include <config.h>
#include "openconnect-internal.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static void progress(void *data, int level, const char *format, ...)
{
	va_list args;
	(void)data;
	(void)level;
	va_start(args, format);
	vfprintf(stderr, format, args);
	va_end(args);
}

int main(int argc, char **argv)
{
	struct openconnect_info *vpninfo;
	const char *reason;
	int ret;

	if (argc < 2 || argc > 3)
		return 2;
	reason = argc == 3 ? argv[2] : "pre-init";

	vpninfo = openconnect_vpninfo_new("Windows script launcher test", NULL,
					  NULL, NULL, progress, NULL);
	if (!vpninfo)
		return 3;

	vpninfo->vpnc_script = _strdup(argv[1]);
	if (!vpninfo->vpnc_script) {
		openconnect_vpninfo_free(vpninfo);
		return 4;
	}

	/* The fixture only prints markers and exits; the real-script case uses pre-init,
	 * which does not change networking. */
	ret = script_config_tun(vpninfo, reason);
	openconnect_vpninfo_free(vpninfo);
	return (argc == 2 ? ret == -EIO : ret == 0) ? 0 : 5;
}

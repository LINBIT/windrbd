#ifndef WINDRBD_H
#define WINDRBD_H

struct drbd_device;

int windrbd_become_primary(struct drbd_device *device, const char **err_str);
int windrbd_become_secondary(struct drbd_device *device, const char **err_str);

	/* Needed by DRBD: ? */
int windrbd_rescan_bus(void);

void windrbd_set_disk_timeout(struct block_device *bdev, unsigned long long timeout);

	/* Use this and %s for printing IPv4 addresses. %pI will print the
         * pointer plus 'I'. IPv6 addresses currently not supported.
         */
char *my_inet_ntoa_r(struct in_addr *addr, char *buf);

#endif

// Mayhem USB device controller for the Kalico MCU firmware's USB CDC-ACM
// transport.
//
// Links the linux-process firmware objects (minus src/linux/main.c and
// src/linux/console.c) with upstream's generic USB serial transport,
// src/generic/usb_cdc.c, which becomes the firmware's console exactly as on
// a USB-attached board.  This file is the board's USB controller (the hooks
// of src/generic/usb_cdc.h): host transactions come from the input file -
// control SETUP packets and OUT data on endpoint 0 (enumeration, descriptor
// requests, CDC line coding) and bulk OUT data (the command stream) - and are
// signalled with usb_notify_ep0()/usb_notify_bulk_out() the way a
// controller's interrupt does.  IN data the firmware sends is accepted (and
// optionally recorded).
//
// Usage: mcu_usb <input> [<sent-data-output>]
//
// Built with -DMAYHEM_USBCANBUS it is also the board's CAN controller (the
// canhw_* hooks of src/generic/canbus.h) for upstream's gs_usb USB-to-CAN
// bridge, src/generic/usb_canbus.c + canserial.c (target mcu_usbcan): then
// type % 4 == 3 is a frame received from the CAN bus,
// [id:4 LE][dlc:1][8 data bytes], handed to canbus_process_data().
//
// Input: a list of records [type][len][len bytes]; type % 3 (% 4 for the
// bridge): 0 = SETUP packet
// (8 bytes, zero padded), 1 = endpoint 0 OUT data, 2 = bulk OUT data.  A
// record's data is offered to the firmware's next read of that endpoint (a
// read longer than the endpoint's packet size gets one packet).
//
// This file may be distributed under the terms of the GNU GPLv3 license.

#define _GNU_SOURCE
#include <errno.h> // errno
#include <fcntl.h> // fcntl
#include <stdio.h> // fprintf
#include <stdlib.h> // exit
#include <string.h> // memcpy
#include <unistd.h> // write
#include "board/irq.h" // irq_wait
#include "board/misc.h" // bootloader_request
#include "command.h" // shutdown
#include "internal.h" // report_errno
#include "sched.h" // sched_main
#include "usb_cdc.h" // usb_notify_ep0
#ifdef MAYHEM_USBCANBUS
#include "canbus.h" // canbus_process_data
#include "canserial.h" // canserial_set_uuid
#define NTYPES 4
#else
#define NTYPES 3
#endif

void
report_errno(char *where, int rc)
{
    int e = errno;
    fprintf(stderr, "Got error %d in %s: (%d)%s\n", rc, where, e, strerror(e));
}

int
set_non_blocking(int fd)
{
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0)
        return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 ? -1 : 0;
}

int
set_close_on_exec(int fd)
{
    return fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 ? -1 : 0;
}

/****************************************************************
 * USB controller hooks (src/generic/usb_cdc.h)
 ****************************************************************/

static uint8_t *in_data;
static size_t in_len, in_pos;
static int out_fd = -1;

// One pending packet per OUT endpoint
struct pending { uint8_t data[256]; int len; };
static struct pending setup_pkt, ep0_pkt, bulk_pkt;

static int_fast8_t
take(struct pending *p, void *data, uint_fast8_t max_len)
{
    if (p->len < 0)
        return -1; // nothing received - controller NAKs
    int n = p->len < max_len ? p->len : max_len;
    memcpy(data, p->data, n);
    p->len = -1;
    return n;
}

static void
record(uint8_t ep, const void *data, uint_fast8_t len)
{
    if (out_fd < 0)
        return;
    uint8_t hdr[2] = {ep, len};
    if (write(out_fd, hdr, 2) < 0 || write(out_fd, data, len) < 0)
        report_errno("write", -1);
}

int_fast8_t
usb_read_bulk_out(void *data, uint_fast8_t max_len)
{
    return take(&bulk_pkt, data, max_len);
}

int_fast8_t
usb_send_bulk_in(void *data, uint_fast8_t len)
{
    record(0x82, data, len);
    return len;
}

int_fast8_t
usb_read_ep0(void *data, uint_fast8_t max_len)
{
    return take(&ep0_pkt, data, max_len);
}

int_fast8_t
usb_read_ep0_setup(void *data, uint_fast8_t max_len)
{
    return take(&setup_pkt, data, max_len);
}

int_fast8_t
usb_send_ep0(const void *data, uint_fast8_t len)
{
    record(0x80, data, len);
    return len;
}

int_fast8_t
usb_send_ep0_progmem(const void *data, uint_fast8_t len)
{
    return usb_send_ep0(data, len);
}

void
usb_stall_ep0(void)
{
    ep0_pkt.len = -1;
    record(0xff, NULL, 0);
}

void
usb_set_address(uint_fast8_t addr)
{
}

void
usb_set_configure(void)
{
}

void
bootloader_request(void)
{
    // CONFIG_HAVE_BOOTLOADER_REQUEST is 0 in this build; never reached
}

#ifdef MAYHEM_USBCANBUS
int
canhw_send(struct canbus_msg *msg)
{
    record(0xca, msg, sizeof(*msg));
    return CANMSG_DATA_LEN(msg);
}

void
canhw_set_filter(uint32_t id)
{
}

void
canhw_get_status(struct canbus_status *status)
{
    memset(status, 0, sizeof(*status));
}
#endif

// Called by irq_wait() when the firmware is idle: deliver the next host
// transaction like the controller's interrupt would, or exit at the end.
void
console_sleep(sigset_t *sigset)
{
    if (in_pos + 2 > in_len)
        exit(0);
    uint8_t type = in_data[in_pos] % NTYPES, len = in_data[in_pos + 1];
    in_pos += 2;
    if (len > in_len - in_pos)
        len = in_len - in_pos;
#ifdef MAYHEM_USBCANBUS
    if (type == 3) {
        uint8_t rec[13];
        memset(rec, 0, sizeof(rec));
        memcpy(rec, in_data + in_pos, len < sizeof(rec) ? len : sizeof(rec));
        in_pos += len;
        struct canbus_msg msg;
        memset(&msg, 0, sizeof(msg));
        memcpy(&msg.id, rec, 4);
        msg.dlc = rec[4];
        memcpy(msg.data, &rec[5], 8);
        canbus_process_data(&msg);
        return;
    }
#endif
    struct pending *p = type == 0 ? &setup_pkt : type == 1 ? &ep0_pkt
                        : &bulk_pkt;
    memset(p->data, 0, sizeof(p->data));
    memcpy(p->data, in_data + in_pos, len);
    p->len = type == 0 ? 8 : len;
    in_pos += len;
    if (type == 2)
        usb_notify_bulk_out();
    else
        usb_notify_ep0();
}

// On a 64-bit host src/command.c passes "%*s" buffer pointers as 32-bit
// offsets from console_receive_buffer() (command_encode_ptr/decode_ptr).
// usb_cdc.c targets 32-bit MCUs and does not define it, and its receive
// buffer is static, so return a base 1GiB below this image's data: any
// pointer into the image's static data is then a positive offset < 2^32
// and round-trips exactly.
void *
console_receive_buffer(void)
{
    return (uint8_t *)&in_pos - 0x40000000;
}

/****************************************************************
 * Startup (mirrors src/linux/main.c)
 ****************************************************************/

void
command_config_reset(uint32_t *args)
{
    if (! sched_is_shutdown())
        shutdown("config_reset only available when shutdown");
    exit(0);
}

int
main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <input> [<sent-data-output>]\n", argv[0]);
        return 2;
    }
    if (argc > 2) {
        out_fd = open(argv[2], O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (out_fd < 0)
            return 2;
    }
    FILE *f = fopen(argv[1], "rb");
    if (!f)
        return 2;
    size_t cap = 0;
    uint8_t chunk[4096];
    size_t n;
    while ((n = fread(chunk, 1, sizeof(chunk), f)) > 0) {
        if (in_len + n > cap) {
            cap = (in_len + n) * 2;
            in_data = realloc(in_data, cap);
            if (!in_data)
                abort();
        }
        memcpy(in_data + in_len, chunk, n);
        in_len += n;
    }
    fclose(f);
    setup_pkt.len = ep0_pkt.len = bulk_pkt.len = -1;
#ifdef MAYHEM_USBCANBUS
    // A board passes its chip serial number; use a fixed one
    static uint8_t chip_serial[12] = "mayhem-kalic";
    canserial_set_uuid(chip_serial, sizeof(chip_serial));
#endif
    sched_main();
    return 0;
}

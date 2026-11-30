// Mayhem CAN "hardware" for the Kalico MCU firmware's CAN transport.
//
// Links the linux-process firmware objects (minus src/linux/main.c and
// src/linux/console.c) with upstream's generic CAN transport,
// src/generic/canserial.c + src/generic/canbus.c, which become the
// firmware's console exactly as on a CAN-attached board.  This file is the
// board's CAN controller (the canhw_* hooks of src/generic/canbus.h): frames
// come from the input file and are handed to canbus_process_data() the way a
// controller's rx interrupt does; transmitted frames are recorded or dropped.
//
// Usage: mcu_canbus <input> [<sent-frames-output>]
//
// Input: a list of 10-byte records [sel][dlc][8 data bytes] (a short last
// record is zero padded).  sel % 4 picks the CAN id: 0 = admin id (0x3f0),
// 1 = the node's assigned id (commands), 2 = assigned id + 1, 3 = 0x3f1
// (the admin reply id, which the node must ignore).
// Until a node id has been assigned, ids 1/2 are 0x100/0x101.
//
// With a second argument every frame the firmware transmits is written to it
// as [id:4 LE][dlc:1][data:8] (used to build seeds).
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
#include "canbus.h" // canbus_process_data
#include "canserial.h" // canserial_set_uuid
#include "command.h" // shutdown
#include "internal.h" // report_errno
#include "sched.h" // sched_main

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
 * CAN controller hooks (src/generic/canbus.h)
 ****************************************************************/

#define REC_SIZE 10

static uint8_t *in_data;
static size_t in_len, in_pos;
static int out_fd = -1;
static uint32_t filter_id = 0x100;

int
canhw_send(struct canbus_msg *msg)
{
    if (out_fd >= 0) {
        uint8_t rec[13];
        memcpy(rec, &msg->id, 4);
        rec[4] = msg->dlc;
        memcpy(&rec[5], msg->data, 8);
        if (write(out_fd, rec, sizeof(rec)) < 0)
            report_errno("write", -1);
    }
    return CANMSG_DATA_LEN(msg);
}

void
canhw_set_filter(uint32_t id)
{
    // canserial calls this with the node's newly assigned id (0 = none)
    filter_id = id ? id : 0x100;
}

void
canhw_get_status(struct canbus_status *status)
{
    memset(status, 0, sizeof(*status));
}

void
bootloader_request(void)
{
    // CONFIG_HAVE_BOOTLOADER_REQUEST is 0 in this build; never reached
}

// Called by irq_wait() when the firmware is idle: deliver the next received
// frame like a CAN rx interrupt would, or exit once the input is consumed.
void
console_sleep(sigset_t *sigset)
{
    if (in_pos >= in_len)
        exit(0);
    uint8_t rec[REC_SIZE];
    memset(rec, 0, sizeof(rec));
    size_t n = in_len - in_pos < REC_SIZE ? in_len - in_pos : REC_SIZE;
    memcpy(rec, in_data + in_pos, n);
    in_pos += n;
    struct canbus_msg msg;
    memset(&msg, 0, sizeof(msg));
    switch (rec[0] % 4) {
    case 0: msg.id = CANBUS_ID_ADMIN; break;
    case 1: msg.id = filter_id; break;
    case 2: msg.id = filter_id + 1; break;
    default: msg.id = CANBUS_ID_ADMIN_RESP; break;
    }
    msg.dlc = rec[1];
    memcpy(msg.data, &rec[2], 8);
    canbus_process_data(&msg);
}

// On a 64-bit host src/command.c passes "%*s" buffer pointers as 32-bit
// offsets from console_receive_buffer() (command_encode_ptr/decode_ptr).
// canserial.c targets 32-bit MCUs and does not define it, and its receive
// buffer (CanData.receive_buf) is static, so return a base 1GiB below this
// image's data: any pointer into the image's static data (where the receive
// buffer lives) is then a positive offset < 2^32 and round-trips exactly.
void *
console_receive_buffer(void)
{
    return (uint8_t *)&filter_id - 0x40000000;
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
        fprintf(stderr, "Usage: %s <input> [<sent-frames-output>]\n", argv[0]);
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
    // A board passes its chip serial number; use a fixed one
    static uint8_t chip_serial[12] = "mayhem-kalic";
    canserial_set_uuid(chip_serial, sizeof(chip_serial));
    sched_main();
    return 0;
}

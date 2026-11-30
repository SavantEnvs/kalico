// libFuzzer harness for the Kalico host serial queue receive path
// (klippy/chelper/serialqueue.c: input_event -> msgblock_check ->
// handle_message -> receive queue -> serialqueue_pull).
//
// The serialqueue is attached to one end of a socketpair, exactly as klippy
// attaches it to a tty or CAN socket.  The harness queues a few host commands
// (so acks/naks and sequence numbers in the input have something to refer
// to), writes the fuzz input into the other end as the MCU's reply stream,
// closes it, and pulls every received message until the queue reports the
// device went away (EOF).  The queue's own background thread does the
// parsing; it is joined (serialqueue_exit) before the next input.
//
// Input: byte 0 bit 0 selects the transport: 0 = UART byte stream (the rest
//        is written as-is), 1 = CAN ('c'; the rest is split into 9-byte
//        records [dlc][8 data bytes] sent as can_frames addressed to the
//        queue's receive id).  Byte 0 bits 1-3 = number of commands queued
//        before the reply is delivered.
//
// This file may be distributed under the terms of the GNU GPLv3 license.

#include <linux/can.h> // struct can_frame
#include <signal.h> // signal
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h> // socketpair
#include <unistd.h> // write
#include "msgblock.h"
#include "serialqueue.h"

#define CLIENT_ID 0x100

static void
write_all(int fd, const uint8_t *p, size_t n)
{
    while (n) {
        ssize_t r = write(fd, p, n);
        if (r <= 0)
            return;
        p += r;
        n -= r;
    }
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // klippy runs serialqueue inside CPython, which ignores SIGPIPE at
    // startup; do the same so a write after the peer closed returns EPIPE.
    static int init;
    if (!init) {
        signal(SIGPIPE, SIG_IGN);
        init = 1;
    }
    if (!size)
        return 0;
    int is_can = data[0] & 1, ncmds = (data[0] >> 1) & 7;
    data++;
    size--;

    int sv[2];
    if (socketpair(AF_UNIX, is_can ? SOCK_SEQPACKET : SOCK_STREAM, 0, sv))
        return 0;
    char name[16] = "fuzz";
    struct serialqueue *sq = serialqueue_alloc(
        sv[0], is_can ? 'c' : 'u', is_can ? CLIENT_ID : 0, name);
    if (!sq) {
        close(sv[0]);
        close(sv[1]);
        return 0;
    }
    serialqueue_set_wire_frequency(sq, is_can ? 1000000. : 250000.);
    serialqueue_set_receive_window(sq, 192);
    serialqueue_set_clock_est(sq, 50000000., 0., 0, 0);
    struct command_queue *cq = serialqueue_alloc_commandqueue();
    int i;
    for (i = 0; i < ncmds; i++) {
        uint8_t cmd[2] = {3, (uint8_t)i}; // small VLQ payloads
        serialqueue_send(sq, cq, cmd, sizeof(cmd), 0, 0, i + 1);
    }

    // Deliver the "MCU" reply stream and signal EOF
    if (is_can) {
        size_t pos = 0;
        while (pos < size) {
            struct can_frame cf;
            memset(&cf, 0, sizeof(cf));
            cf.can_id = CLIENT_ID + 1;
            size_t n = size - pos < 9 ? size - pos : 9;
            cf.can_dlc = data[pos] % (CAN_MAX_DLEN + 1);
            if (n > 1)
                memcpy(cf.data, &data[pos + 1], n - 1);
            write_all(sv[1], (uint8_t *)&cf, sizeof(cf));
            pos += n;
        }
    } else {
        write_all(sv[1], data, size);
    }
    close(sv[1]);

    // Drain everything the queue received until it reports EOF
    struct pull_queue_message pqm;
    for (;;) {
        serialqueue_pull(sq, &pqm);
        if (pqm.len < 0)
            break;
    }
    char stats[512];
    serialqueue_get_stats(sq, stats, sizeof(stats));
    struct pull_queue_message old[16];
    serialqueue_extract_old(sq, 0, old, 16);
    serialqueue_extract_old(sq, 1, old, 16);

    serialqueue_exit(sq);
    serialqueue_free(sq); // also empties the command queue's lists
    serialqueue_free_commandqueue(cq);
    close(sv[0]);
    return 0;
}

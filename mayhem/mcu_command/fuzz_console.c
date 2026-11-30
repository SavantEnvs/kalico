// Mayhem fuzz console for the Kalico linux-process MCU firmware.
//
// Replaces src/linux/main.c and src/linux/console.c (and nothing else): the
// firmware is built exactly as upstream builds it (CONFIG_MACH_LINUX), but
// instead of reading the host byte stream from a pseudo-tty this console reads
// it from the file named on the command line, then runs the firmware's own
// scheduler (sched_main) which dispatches every message block through
// command_find_and_dispatch() into the command handlers.  The process exits
// once the whole input has been consumed and the firmware goes idle.
//
// Usage: mcu_command <input> [<response-output>]
//
// Input format:
//   byte 0 bit 0 = 1  -> "raw" mode: the remaining bytes are the serial
//                        stream exactly as the host would send it (framing,
//                        sequence numbers and CRC as-is).
//   byte 0 bit 0 = 0  -> "message" mode: the rest is a list of
//                        [len][len bytes of message payload] records; each
//                        payload is framed the way the host transport does
//                        (len, seq, payload, crc16, sync; see
//                        klippy/chelper/serialqueue.c), with consecutive
//                        sequence numbers, so the fuzzer reaches the command
//                        parser instead of fighting the CRC.
//
// The optional second argument receives the framed responses the firmware
// sends back (used by mayhem/test.sh); without it responses are encoded and
// discarded.
//
// This file may be distributed under the terms of the GNU GPLv3 license.

#define _GNU_SOURCE
#include <errno.h> // errno
#include <fcntl.h> // fcntl
#include <stdio.h> // fprintf
#include <stdlib.h> // exit
#include <string.h> // memmove
#include <unistd.h> // read
#include "board/irq.h" // irq_wait
#include "board/misc.h" // console_sendf
#include "command.h" // command_find_and_dispatch
#include "internal.h" // console_setup
#include "sched.h" // sched_main

// Report 'errno' in a message written to stderr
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
    if (flags < 0) {
        report_errno("fcntl getfl", flags);
        return -1;
    }
    int ret = fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    if (ret < 0) {
        report_errno("fcntl setfl", flags);
        return -1;
    }
    return 0;
}

int
set_close_on_exec(int fd)
{
    int ret = fcntl(fd, F_SETFD, FD_CLOEXEC);
    if (ret < 0) {
        report_errno("fcntl set cloexec", ret);
        return -1;
    }
    return 0;
}

/****************************************************************
 * Input stream
 ****************************************************************/

static uint8_t *in_data;
static size_t in_len, in_pos;
static int out_fd = -1;

static void
append(uint8_t **buf, size_t *len, size_t *cap, const uint8_t *src, size_t n)
{
    if (!n)
        return;
    if (*len + n > *cap) {
        *cap = (*len + n) * 2 + 64;
        *buf = realloc(*buf, *cap);
        if (!*buf)
            abort();
    }
    memcpy(*buf + *len, src, n);
    *len += n;
}

static void
build_stream(const uint8_t *data, size_t size)
{
    size_t cap = 0;
    in_data = NULL;
    in_len = in_pos = 0;
    if (!size)
        return;
    if (data[0] & 1) {
        append(&in_data, &in_len, &cap, data + 1, size - 1);
        return;
    }
    size_t pos = 1;
    uint8_t seq = 0; // the MCU expects sequence 0 first (src/command.c)
    while (pos < size) {
        size_t plen = data[pos++];
        if (plen > MESSAGE_PAYLOAD_MAX)
            plen = MESSAGE_PAYLOAD_MAX;
        if (plen > size - pos)
            plen = size - pos;
        uint8_t frame[MESSAGE_MAX];
        uint8_t flen = plen + MESSAGE_MIN;
        frame[MESSAGE_POS_LEN] = flen;
        frame[MESSAGE_POS_SEQ] = MESSAGE_DEST | (seq & MESSAGE_SEQ_MASK);
        memcpy(&frame[MESSAGE_HEADER_SIZE], data + pos, plen);
        uint16_t crc = crc16_ccitt(frame, flen - MESSAGE_TRAILER_SIZE);
        frame[flen - MESSAGE_TRAILER_CRC] = crc >> 8;
        frame[flen - MESSAGE_TRAILER_CRC + 1] = crc;
        frame[flen - MESSAGE_TRAILER_SYNC] = MESSAGE_SYNC;
        append(&in_data, &in_len, &cap, frame, flen);
        pos += plen;
        seq++;
    }
}

int
console_setup(char *name, mode_t mode, gid_t group)
{
    FILE *f = fopen(name, "rb");
    if (!f) {
        report_errno("fopen", -1);
        return -1;
    }
    uint8_t *data = NULL;
    size_t len = 0, cap = 0;
    uint8_t chunk[4096];
    size_t n;
    while ((n = fread(chunk, 1, sizeof(chunk), f)) > 0)
        append(&data, &len, &cap, chunk, n);
    fclose(f);
    build_stream(data, len);
    free(data);
    return 0;
}

/****************************************************************
 * Console handling (mirrors src/linux/console.c)
 ****************************************************************/

static struct task_wake console_wake;
static uint8_t receive_buf[4096];
static int receive_pos;
static volatile int dispatching;

void *
console_receive_buffer(void)
{
    return receive_buf;
}

// Process any incoming commands
void
console_task(void)
{
    if (!sched_check_wake(&console_wake))
        return;

    // "Read" data from the input file
    size_t ret = sizeof(receive_buf) - receive_pos;
    if (ret > in_len - in_pos)
        ret = in_len - in_pos;
    if (ret) {
        memcpy(&receive_buf[receive_pos], in_data + in_pos, ret);
        in_pos += ret;
    }

    // Find and dispatch message blocks in the input.  A command that shuts
    // the firmware down longjmps out of the dispatch; 'dispatching' records
    // that so console_sleep() resumes with the bytes still buffered (the
    // interrupted block is then handled like a host retransmit).
    int len = receive_pos + ret;
    receive_pos = len;
    uint_fast8_t pop_count, msglen = len > MESSAGE_MAX ? MESSAGE_MAX : len;
    dispatching = 1;
    int r = command_find_and_dispatch(receive_buf, msglen, &pop_count);
    dispatching = 0;
    if (r) {
        len -= pop_count;
        if (len) {
            memmove(receive_buf, &receive_buf[pop_count], len);
            sched_wake_task(&console_wake);
        }
    }
    receive_pos = len;
}


// Encode and transmit a "response" message
void
console_sendf(const struct command_encoder *ce, va_list args)
{
    uint8_t buf[MESSAGE_MAX];
    uint_fast8_t msglen = command_encode_and_frame(buf, ce, args);
    if (out_fd >= 0) {
        ssize_t ret = write(out_fd, buf, msglen);
        if (ret < 0)
            report_errno("write", ret);
    }
}

// Called by irq_wait() when the firmware is idle.  The real console sleeps
// in ppoll() for more tty input; here more input is either still in the
// file (wake the console task) or the input is exhausted (exit).
void
console_sleep(sigset_t *sigset)
{
    if (in_pos < in_len || (dispatching && receive_pos)) {
        dispatching = 0;
        sched_wake_task(&console_wake);
        return;
    }
    exit(0);
}

/****************************************************************
 * Startup (mirrors src/linux/main.c)
 ****************************************************************/

// The real handler re-executes the process; a fuzz run ends instead.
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
        fprintf(stderr, "Usage: %s <input> [<response-output>]\n", argv[0]);
        return 2;
    }
    if (argc > 2) {
        out_fd = open(argv[2], O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (out_fd < 0) {
            report_errno("open", out_fd);
            return 2;
        }
    }
    if (console_setup(argv[1], 0, -1))
        return 2;
    sched_wake_task(&console_wake);
    sched_main();
    return 0;
}

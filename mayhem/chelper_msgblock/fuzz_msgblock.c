// libFuzzer harness for the Kalico host-side MCU message framing
// (klippy/chelper/msgblock.c).
//
// The fuzz input is the byte stream received from an MCU.  It is consumed
// exactly the way serialqueue.c's input_event() consumes its receive buffer:
// msgblock_check() finds frame boundaries (resyncing on garbage), and each
// valid frame's VLQ payload is decoded with msgblock_decode().  The decoded
// integers are then re-encoded with message_alloc_and_encode(), framed, and
// checked/decoded again; a frame that does not round-trip aborts.
//
// This file may be distributed under the terms of the GNU GPLv3 license.

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "msgblock.h"

static void
frame_payload(uint8_t *frame, const uint8_t *payload, int plen)
{
    int flen = plen + MESSAGE_MIN;
    frame[MESSAGE_POS_LEN] = flen;
    frame[MESSAGE_POS_SEQ] = MESSAGE_DEST;
    memcpy(&frame[MESSAGE_HEADER_SIZE], payload, plen);
    uint16_t crc = msgblock_crc16_ccitt(frame, flen - MESSAGE_TRAILER_SIZE);
    frame[flen - MESSAGE_TRAILER_CRC] = crc >> 8;
    frame[flen - MESSAGE_TRAILER_CRC + 1] = crc;
    frame[flen - MESSAGE_TRAILER_SYNC] = MESSAGE_SYNC;
}

static void
handle_frame(uint8_t *msg, int msglen)
{
    // Count the VLQ integers in the payload (one per byte without bit 7)
    int count = 0, i;
    for (i = MESSAGE_HEADER_SIZE; i < msglen - MESSAGE_TRAILER_SIZE; i++)
        if (!(msg[i] & 0x80))
            count++;
    uint32_t data[MESSAGE_MAX];
    if (msgblock_decode(data, count, msg, msglen) < 0)
        return;

    // Round trip: encode the values again, frame them, and re-parse
    struct queue_message *qm = message_alloc_and_encode(data, count);
    if (qm->len > 0) {
        uint8_t frame[MESSAGE_MAX];
        frame_payload(frame, qm->msg, qm->len);
        uint8_t need_sync = 0;
        int ret = msgblock_check(&need_sync, frame, qm->len + MESSAGE_MIN);
        if (ret != qm->len + MESSAGE_MIN)
            abort();
        uint32_t data2[MESSAGE_MAX];
        if (msgblock_decode(data2, count, frame, ret) < 0)
            abort();
        if (memcmp(data, data2, count * sizeof(data[0])) != 0)
            abort();
    }
    message_free(qm);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Private copy: msgblock_check() takes a mutable buffer
    uint8_t *buf = malloc(size ? size : 1);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    uint8_t need_sync = 0;
    int pos = 0, len = size;
    while (pos < len) {
        int ret = msgblock_check(&need_sync, &buf[pos], len - pos);
        if (!ret)
            break; // need more data
        if (ret > 0) {
            handle_frame(&buf[pos], ret);
            pos += ret;
        } else {
            pos += -ret;
        }
    }
    free(buf);
    return 0;
}

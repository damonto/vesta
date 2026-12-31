// Exercise a single Vesta CCID interface. The harness verifies the device node.
#include <fcntl.h>
#include <linux/usbdevice_fs.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

enum { HEADER = 10, BULK_OUT = 0x01, BULK_IN = 0x82 };

static int bulk(int fd, unsigned ep, uint8_t *bytes, unsigned length)
{
    struct usbdevfs_bulktransfer transfer = {
        .ep = ep, .len = length, .timeout = 3000, .data = bytes,
    };
    int count = ioctl(fd, USBDEVFS_BULK, &transfer);
    if (count < 0) {
        perror(ep == BULK_IN ? "CCID bulk IN" : "CCID bulk OUT");
        exit(EXIT_FAILURE);
    }
    return count;
}

static int control_in(int fd, uint8_t type, uint8_t request, uint16_t value,
                      uint8_t *bytes, uint16_t length)
{
    struct usbdevfs_ctrltransfer transfer = {
        .bRequestType = type, .bRequest = request, .wValue = value,
        .wLength = length, .timeout = 3000, .data = bytes,
    };
    int count = ioctl(fd, USBDEVFS_CONTROL, &transfer);
    if (count < 0) {
        perror("CCID control IN");
        exit(EXIT_FAILURE);
    }
    return count;
}

static void check_clock_and_rates(int fd)
{
    // CCID 1.1 §§5.1 and 5.3. One configuration and one interface.
    uint8_t descriptors[256];
    int size = control_in(fd, 0x80, 6, 0x0200, descriptors, sizeof(descriptors));
    const uint8_t frequencies[] = {0xa0, 0x0f, 0, 0}; // 4000 kHz
    const uint8_t rates[] = {1, 0x2a, 0, 0, 0x24, 0xf4, 0, 0, 0x48, 0xe8, 1, 0, 0x90, 0xd0, 3, 0, 0x20, 0xa1, 7, 0};
    for (int offset = 0; offset + 2 <= size;) {
        const uint8_t *d = descriptors + offset;
        if (d[0] < 2 || d[0] > size - offset)
            break;
        if (d[1] == 0x21 && d[0] == 54) {
            if (d[5] != 0x06) {
                fprintf(stderr, "Expected 3 V and 1.8 V in bVoltageSupport, got 0x%02x\n", d[5]);
                exit(EXIT_FAILURE);
            }
            uint8_t list[sizeof(rates)];
            if (d[18] == 1 && d[27] == sizeof(rates) / 4 &&
                !memcmp(d + 10, frequencies, 4) && !memcmp(d + 14, frequencies, 4) &&
                !memcmp(d + 19, rates, 4) && !memcmp(d + 23, rates + sizeof(rates) - 4, 4) &&
                control_in(fd, 0xa1, 2, 0, list, sizeof(frequencies)) == sizeof(frequencies) &&
                !memcmp(list, frequencies, sizeof(frequencies)) &&
                control_in(fd, 0xa1, 3, 0, list, sizeof(rates)) == sizeof(rates) &&
                !memcmp(list, rates, sizeof(rates)))
                return;
            break;
        }
        offset += d[0];
    }
    fprintf(stderr, "CCID class descriptor and clock/rate requests disagree\n");
    exit(EXIT_FAILURE);
}

// All test requests fit in one packet and use slot zero.
static void send_frame(int fd, uint8_t type, uint8_t seq, const uint8_t *data, uint8_t len)
{
    uint8_t frame[HEADER + UINT8_MAX] = {type, len, 0, 0, 0, 0, seq};
    if (len)
        memcpy(frame + HEADER, data, len);
    if (bulk(fd, BULK_OUT, frame, HEADER + len) != HEADER + len) {
        fprintf(stderr, "Short CCID write at sequence %u\n", seq);
        exit(EXIT_FAILURE);
    }
}

// Each response must come from the active ICC and report success.
static void receive_frame(int fd, uint8_t type, uint8_t seq, const uint8_t *data, uint8_t len)
{
    uint8_t frame[64];
    int count = bulk(fd, BULK_IN, frame, sizeof(frame));
    if (count < HEADER || frame[0] != type || frame[5] != 0 || frame[6] != seq ||
        frame[7] != 0 || frame[8] != 0 || frame[9] != 0 ||
        frame[1] != count - HEADER || frame[2] || frame[3] || frame[4]) {
        fprintf(stderr, "Unexpected CCID header for type %#x, sequence %u (%d bytes)\n",
                type, seq, count);
        exit(EXIT_FAILURE);
    }
    if (type == 0x80 ? count == HEADER :
        (frame[1] != len || (len && memcmp(frame + HEADER, data, len)))) {
        fprintf(stderr, "Unexpected CCID payload at sequence %u\n", seq);
        exit(EXIT_FAILURE);
    }
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "Usage: %s DEVICE_NODE\n", argv[0]);
        return EXIT_FAILURE;
    }
    int fd = open(argv[1], O_RDWR);
    if (fd < 0) {
        perror("open USB device");
        return EXIT_FAILURE;
    }
    struct usbdevfs_setinterface setting = {.interface = 0, .altsetting = 0};
    if (ioctl(fd, USBDEVFS_CLAIMINTERFACE, &setting.interface) < 0) {
        perror("claim CCID interface");
        return EXIT_FAILURE;
    }
    check_clock_and_rates(fd);

    const uint8_t t0_params[] = {0x94, 0, 0, 10, 0};
    send_frame(fd, 0x62, 1, NULL, 0); // IccPowerOn
    receive_frame(fd, 0x80, 1, NULL, 0);
    send_frame(fd, 0x61, 2, t0_params, sizeof(t0_params)); // SetParameters
    receive_frame(fd, 0x82, 2, t0_params, sizeof(t0_params));
    const uint8_t automatic[8] = {0};
    const uint8_t negotiated[] = {0xa0, 0x0f, 0, 0, 0x24, 0xf4, 0, 0};
    send_frame(fd, 0x73, 13, automatic, sizeof(automatic));
    receive_frame(fd, 0x84, 13, negotiated, sizeof(negotiated));
    send_frame(fd, 0x6c, 3, NULL, 0); // Leave a GetParameters response unread.
    if (ioctl(fd, USBDEVFS_SETINTERFACE, &setting) < 0) {
        perror("reselect CCID interface");
        return EXIT_FAILURE;
    }
    send_frame(fd, 0x65, 4, NULL, 0); // GetSlotStatus
    receive_frame(fd, 0x81, 4, NULL, 0);
    send_frame(fd, 0x6c, 5, NULL, 0);
    receive_frame(fd, 0x82, 5, t0_params, sizeof(t0_params));

    // Abort an unread GET CHALLENGE response. The abort pair shares a
    // sequence number independent of the transfer being abandoned.
    const uint8_t challenge[] = {0, 0x84, 0, 0, 8};
    send_frame(fd, 0x6f, 6, challenge, sizeof(challenge));
    struct usbdevfs_ctrltransfer abort_request = {
        .bRequestType = 0x21, .bRequest = 1, .wValue = 7 << 8, .timeout = 3000,
    };
    if (ioctl(fd, USBDEVFS_CONTROL, &abort_request) < 0) {
        perror("abort CCID transfer");
        return EXIT_FAILURE;
    }
    send_frame(fd, 0x72, 7, NULL, 0);
    const uint8_t aborted[HEADER] = {0x80, 0, 0, 0, 0, 0, 6, 0x40, 0xff, 0};
    uint8_t reply[64];
    if (bulk(fd, BULK_IN, reply, sizeof(reply)) != HEADER ||
        memcmp(reply, aborted, HEADER)) {
        fprintf(stderr, "Unexpected aborted DataBlock\n");
        return EXIT_FAILURE;
    }
    receive_frame(fd, 0x81, 7, NULL, 0);
    send_frame(fd, 0x6f, 8, challenge, sizeof(challenge));
    const uint8_t challenge_header[HEADER] = {0x80, 10, 0, 0, 0, 0, 8, 0, 0, 0};
    if (bulk(fd, BULK_IN, reply, sizeof(reply)) != HEADER + 10 ||
        memcmp(reply, challenge_header, HEADER) ||
        reply[HEADER + 8] != 0x90 || reply[HEADER + 9] != 0) {
        fprintf(stderr, "Fresh GET CHALLENGE failed after ABORT\n");
        return EXIT_FAILURE;
    }
    // Abort a warm reset before collecting its ATR (CCID table 6.1-2).
    send_frame(fd, 0x62, 9, NULL, 0);
    abort_request.wValue = 10 << 8;
    if (ioctl(fd, USBDEVFS_CONTROL, &abort_request) < 0) {
        perror("abort ICC activation");
        return EXIT_FAILURE;
    }
    send_frame(fd, 0x72, 10, NULL, 0);
    const uint8_t inactive_replies[][HEADER] = {
        {0x80, 0, 0, 0, 0, 0, 9, 0x41, 0xff, 0},
        {0x81, 0, 0, 0, 0, 0, 10, 1, 0, 1},
    };
    for (size_t i = 0; i < sizeof(inactive_replies) / sizeof(inactive_replies[0]); i++) {
        if (bulk(fd, BULK_IN, reply, sizeof(reply)) != HEADER ||
            memcmp(reply, inactive_replies[i], HEADER)) {
            fprintf(stderr, "Unexpected reply to aborted ICC activation\n");
            return EXIT_FAILURE;
        }
    }
    // An inactive ICC is still present. T0APDU must report an unmanaged protocol.
    send_frame(fd, 0x6a, 11, NULL, 0);
    const uint8_t inactive_t0[HEADER] = {0x81, 0, 0, 0, 0, 0, 11, 0x41, 0xf6, 1};
    if (bulk(fd, BULK_IN, reply, sizeof(reply)) != HEADER ||
        memcmp(reply, inactive_t0, HEADER)) {
        fprintf(stderr, "Unexpected T0APDU status on the inactive slot\n");
        return EXIT_FAILURE;
    }
    send_frame(fd, 0x62, 12, NULL, 0);
    receive_frame(fd, 0x80, 12, NULL, 0);
    // A different voltage on this active 1.8 V slot requires deactivation
    // (CCID 1.1 table 6.1-2). The following activation must be cold.
    uint8_t switch_voltage[HEADER] = {0x62, 0, 0, 0, 0, 0, 13, 2, 0, 0};
    const uint8_t power_error[HEADER] = {0x80, 0, 0, 0, 0, 0, 13, 0x41, 7, 0};
    const uint8_t powered_off[HEADER] = {0x81, 0, 0, 0, 0, 0, 14, 1, 0, 1};
    if (bulk(fd, BULK_OUT, switch_voltage, HEADER) != HEADER ||
        bulk(fd, BULK_IN, reply, sizeof(reply)) != HEADER || memcmp(reply, power_error, HEADER)) {
        fprintf(stderr, "Unexpected response to a voltage change on the active slot\n");
        return EXIT_FAILURE;
    }
    send_frame(fd, 0x65, 14, NULL, 0);
    if (bulk(fd, BULK_IN, reply, sizeof(reply)) != HEADER || memcmp(reply, powered_off, HEADER)) {
        fprintf(stderr, "Slot still active after a power selection error\n");
        return EXIT_FAILURE;
    }
    // Select 3 V explicitly on the inactive slot, as a host choosing the
    // highest advertised supply would do.
    switch_voltage[6] = 15;
    if (bulk(fd, BULK_OUT, switch_voltage, HEADER) != HEADER)
        return EXIT_FAILURE;
    receive_frame(fd, 0x80, 15, NULL, 0);
    // The next PC/SC driver opens a reader whose previous client closed
    // between issuing GetSlotStatus and collecting the corresponding reply.
    send_frame(fd, 0x65, 16, NULL, 0);
    close(fd);
    puts("CCID descriptor and class requests agreed on 4 MHz and five rates; T=0 negotiated 62500 bit/s.");
    puts("CCID interface reselection retired the old reply and preserved active T=0 parameters.");
    puts("CCID ABORT retired the unread DataBlock and a fresh transfer completed.");
    puts("Aborting an unread ATR powered the slot off and a fresh activation succeeded.");
    puts("A voltage selection error powered off the slot and a fresh activation succeeded.");
    return EXIT_SUCCESS;
}

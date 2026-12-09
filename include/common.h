/* SPDX-License-Identifier: MIT */
/**
 * Common types and definitions for port knocking eBPF programs
 */

#ifndef _COMMON_H
#define _COMMON_H

#include <stdint.h>

/* Define eBPF type aliases for portability */
#if defined(__linux__)
#include <linux/types.h>
#else
typedef uint8_t __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;
#endif

/* Event types */
#define KNOCK_SUCCESS 1
#define KNOCK_FAILED 2
#define KNOCK_TIMEOUT 3

/* Maximum ports in knock sequence */
#define MAX_SEQUENCE_LEN 10
#define MAX_TRACKED_PORTS 5

/**
 * Configuration structure - set by userspace
 */
struct config_t {
    __u32 knock_timeout_ms;    // Max time between knocks (ms)
    __u32 target_port;         // Port to open after valid knock
    __u8 enabled;              // Enable/disable port knocking
};

/**
 * State of a single knock attempt
 */
struct knock_stage_t {
    __u16 port;
    __u8 matched;
};

/**
 * Tracker for a single source IP's knock attempts
 */
struct knock_tracker_t {
    __u8 stage;                    // Current position in sequence
    __u16 last_port;              // Last port knocked
    __u64 timestamp;              // Last knock timestamp
    __u8 ports_hit;               // Number of ports correctly hit
    __u8 history[MAX_TRACKED_PORTS]; // Recent port attempts
};

/**
 * Simplified knock state
 */
struct knock_state_t {
    __u32 src_ip;
    __u8 current_stage;
    __u64 last_knock_time;
};

/**
 * Event sent to userspace via ringbuf
 */
struct knock_event_t {
    __u8 type;           // KNOCK_SUCCESS, KNOCK_FAILED, etc.
    __u32 src_ip;        // Source IP of knock
    __u32 dest_port;     // Destination port
    __u64 timestamp;     // Event timestamp
    __u8 sequence[10];   // Ports in sequence
};

/**
 * Command from userspace to eBPF
 */
struct knock_cmd_t {
    __u8 cmd;            // CMD_*
    __u32 target_ip;     // Target to modify
    __u32 new_allowed_ip; // IP to allow
};

#define CMD_OPEN_PORT 1
#define CMD_CLOSE_PORT 2
#define CMD_RESET 3
#define CMD_SET_CONFIG 4

#endif /* _COMMON_H */

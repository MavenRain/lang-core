/* The part of the Solo5 v0.14.0 interface that the image sources use, for a
   host test. The declarations are those of the real header. */
#ifndef FAKE_SOLO5_H
#define FAKE_SOLO5_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    SOLO5_R_OK = 0,
    SOLO5_R_AGAIN,
    SOLO5_R_EINVAL,
    SOLO5_R_EUNSPEC
} solo5_result_t;

struct solo5_start_info {
    const char *cmdline;
    uintptr_t heap_start;
    size_t heap_size;
};

#define SOLO5_EXIT_SUCCESS 0
#define SOLO5_EXIT_FAILURE 1

typedef uint64_t solo5_time_t;
typedef uint64_t solo5_handle_t;
typedef uint64_t solo5_handle_set_t;

int solo5_app_main(const struct solo5_start_info *info);
void solo5_exit(int status) __attribute__((noreturn));
solo5_time_t solo5_clock_monotonic(void);
void solo5_yield(solo5_time_t deadline, solo5_handle_set_t *ready_set);
void solo5_console_write(const char *buf, size_t size);

#define SOLO5_NET_ALEN 6
#define SOLO5_NET_HLEN 14
#define SOLO5_NET_OFFLOAD_TX_CSUM (1U << 0)
#define SOLO5_NET_OFFLOAD_TX_TSO4 (1U << 1)
#define SOLO5_NET_OFFLOAD_TX_TSO6 (1U << 2)
#define SOLO5_NET_OFFLOAD_TX_USO  (1U << 3)
#define SOLO5_NET_OFFLOAD_RX_CSUM (1U << 4)
#define SOLO5_NET_OFFLOAD_RX_GRO  (1U << 5)

struct solo5_net_info {
    uint8_t mac_address[SOLO5_NET_ALEN];
    size_t mtu; /* Not including Ethernet header */
    uint32_t offloads; /* SOLO5_NET_OFFLOAD_* enabled on this device */
    size_t max_frame; /* Max frame size (including Ethernet header) accepted by
                         (solo5_net_write) and required by (solo5_net_read);
                         mtu + SOLO5_NET_HLEN if no TSO/USO/GRO. */
};

solo5_result_t solo5_net_acquire(const char *name, solo5_handle_t *handle,
                                 struct solo5_net_info *info);
solo5_result_t solo5_net_write(solo5_handle_t handle, const uint8_t *buf,
                               size_t size);
solo5_result_t solo5_net_read(solo5_handle_t handle, uint8_t *buf, size_t size,
                              size_t *read_size);

#endif

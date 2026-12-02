/*
 * Copyright (c) 2015-2019 Contributors as noted in the AUTHORS file
 *
 * This file is part of Solo5, a sandboxed execution environment.
 *
 * Permission to use, copy, modify, and/or distribute this software
 * for any purpose with or without fee is hereby granted, provided
 * that the above copyright notice and this permission notice appear
 * in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL
 * WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR
 * CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS
 * OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT,
 * NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
 * CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*
 * hvt_hvf.h: macOS Hypervisor.framework (HVF) backend definitions.
 */

#ifndef HVT_HV_HVF_H
#define HVT_HV_HVF_H

#include <Hypervisor/Hypervisor.h>
#include <pthread.h>

struct hvt_b {
    size_t ipa_granule;
    uint64_t block_view_handle, block_view_gpa, block_view_size;
    bool block_extents;
    hv_vcpu_t vcpu;
    /*
     * Owned by the framework, valid for the lifetime of the vcpu and updated
     * in place by every hv_vcpu_run().
     */
    hv_vcpu_exit_t *vcpu_exit;

    /* Ring I/O (pipe-based notification, as on the BSD backends) */
    int kick_net_pipe[2];
    pthread_t io_thread_net;
    hvt_gpa_t net_ring_gpa;
};

#endif /* HVT_HV_HVF_H */

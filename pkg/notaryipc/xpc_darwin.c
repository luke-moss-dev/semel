//go:build darwin && cgo

#include "xpc_darwin.h"

#include <dispatch/dispatch.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <xpc/xpc.h>

#define SEMEL_XPC_PROTOCOL_VERSION 1ULL
#define SEMEL_XPC_MAX_BYTES 65536U

struct semel_xpc_call {
    pthread_mutex_t mu;
    dispatch_semaphore_t sem;
    xpc_connection_t conn;
    xpc_object_t reply;
    int refcount;
    bool caller_done;
    bool reply_done;
    bool canceled;
};

static void semel_xpc_call_destroy(semel_xpc_call_t *call) {
    if (call == NULL) {
        return;
    }
    if (call->reply != NULL) {
        xpc_release(call->reply);
        call->reply = NULL;
    }
    if (call->conn != NULL) {
        xpc_connection_cancel(call->conn);
        xpc_release(call->conn);
        call->conn = NULL;
    }
    if (call->sem != NULL) {
        dispatch_release(call->sem);
        call->sem = NULL;
    }
    pthread_mutex_destroy(&call->mu);
    free(call);
}

semel_xpc_call_t *semel_xpc_call_new(void) {
    semel_xpc_call_t *call = (semel_xpc_call_t *)calloc(1, sizeof(semel_xpc_call_t));
    if (call == NULL) {
        return NULL;
    }
    if (pthread_mutex_init(&call->mu, NULL) != 0) {
        free(call);
        return NULL;
    }
    call->sem = dispatch_semaphore_create(0);
    if (call->sem == NULL) {
        pthread_mutex_destroy(&call->mu);
        free(call);
        return NULL;
    }
    call->refcount = 1;
    return call;
}

void semel_xpc_call_cancel(semel_xpc_call_t *call) {
    if (call == NULL) {
        return;
    }
    pthread_mutex_lock(&call->mu);
    call->canceled = true;
    if (call->conn != NULL) {
        xpc_connection_cancel(call->conn);
    }
    dispatch_semaphore_signal(call->sem);
    pthread_mutex_unlock(&call->mu);
}

void semel_xpc_call_release(semel_xpc_call_t *call) {
    if (call == NULL) {
        return;
    }
    bool should_destroy = false;
    pthread_mutex_lock(&call->mu);
    call->refcount--;
    if (call->refcount == 0) {
        should_destroy = true;
    }
    pthread_mutex_unlock(&call->mu);
    if (should_destroy) {
        semel_xpc_call_destroy(call);
    }
}

int semel_xpc_send_mach(
    semel_xpc_call_t *call,
    const char *service_name,
    const char *peer_requirement,
    const uint8_t *req_payload,
    size_t req_len,
    uint64_t timeout_ms,
    uint8_t **out_payload,
    size_t *out_len
) {
    if (call == NULL ||
        service_name == NULL || service_name[0] == '\0' ||
        peer_requirement == NULL || peer_requirement[0] == '\0' ||
        req_payload == NULL || req_len == 0 || req_len > SEMEL_XPC_MAX_BYTES ||
        out_payload == NULL || out_len == NULL) {
        return SEMEL_XPC_ERR_INVALID_ARG;
    }

    *out_payload = NULL;
    *out_len = 0;

    // Clamp timeout_ms to [1, INT64_MAX / NSEC_PER_MSEC] to prevent 0-truncation or int64 overflow.
    if (timeout_ms == 0) {
        timeout_ms = 1;
    }
    const uint64_t max_ms = (uint64_t)(INT64_MAX / (int64_t)NSEC_PER_MSEC);
    if (timeout_ms > max_ms) {
        timeout_ms = max_ms;
    }

    pthread_mutex_lock(&call->mu);
    bool pre_canceled = call->canceled;
    pthread_mutex_unlock(&call->mu);
    if (pre_canceled) {
        return SEMEL_XPC_ERR_CANCELED;
    }

    dispatch_queue_t queue = dispatch_queue_create("dev.semel.notary.client.xpc", DISPATCH_QUEUE_SERIAL);
    if (queue == NULL) {
        return SEMEL_XPC_ERR_ALLOC;
    }

    xpc_connection_t conn = xpc_connection_create_mach_service(service_name, queue, 0);
    if (conn == NULL) {
        dispatch_release(queue);
        return SEMEL_XPC_ERR_UNREACHABLE;
    }

    if (xpc_connection_set_peer_code_signing_requirement(conn, peer_requirement) != 0) {
        xpc_connection_cancel(conn);
        xpc_release(conn);
        dispatch_release(queue);
        return SEMEL_XPC_ERR_REQUIREMENT_REJECTED;
    }

    xpc_connection_set_event_handler(conn, ^(xpc_object_t event) {
        (void)event;
    });

    pthread_mutex_lock(&call->mu);
    if (call->canceled) {
        pthread_mutex_unlock(&call->mu);
        xpc_connection_cancel(conn);
        xpc_release(conn);
        dispatch_release(queue);
        return SEMEL_XPC_ERR_CANCELED;
    }
    call->conn = conn;
    pthread_mutex_unlock(&call->mu);

    xpc_connection_activate(conn);

    xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
    if (req == NULL) {
        pthread_mutex_lock(&call->mu);
        call->conn = NULL;
        pthread_mutex_unlock(&call->mu);
        xpc_connection_cancel(conn);
        xpc_release(conn);
        dispatch_release(queue);
        return SEMEL_XPC_ERR_ALLOC;
    }
    xpc_dictionary_set_uint64(req, "protocol_version", SEMEL_XPC_PROTOCOL_VERSION);
    xpc_dictionary_set_data(req, "payload", req_payload, req_len);

    // Retain call handle for the asynchronous reply block.
    pthread_mutex_lock(&call->mu);
    call->refcount++;
    pthread_mutex_unlock(&call->mu);

    xpc_connection_send_message_with_reply(conn, req, queue, ^(xpc_object_t reply) {
        bool should_destroy = false;
        pthread_mutex_lock(&call->mu);
        if (!call->caller_done && !call->reply_done) {
            if (reply != NULL) {
                call->reply = xpc_retain(reply);
            }
            call->reply_done = true;
            dispatch_semaphore_signal(call->sem);
        }
        call->refcount--;
        if (call->refcount == 0) {
            should_destroy = true;
        }
        pthread_mutex_unlock(&call->mu);
        if (should_destroy) {
            semel_xpc_call_destroy(call);
        }
    });
    xpc_release(req);

    dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, (int64_t)(timeout_ms * NSEC_PER_MSEC));
    (void)dispatch_semaphore_wait(call->sem, deadline);

    xpc_object_t reply = NULL;
    bool got_reply = false;
    bool was_canceled = false;
    xpc_connection_t owned_conn = NULL;

    pthread_mutex_lock(&call->mu);
    call->caller_done = true;
    was_canceled = call->canceled;
    owned_conn = call->conn;
    call->conn = NULL;
    if (call->reply_done) {
        reply = call->reply;
        call->reply = NULL;
        got_reply = true;
    }
    pthread_mutex_unlock(&call->mu);

    if (owned_conn != NULL) {
        xpc_connection_cancel(owned_conn);
        xpc_release(owned_conn);
    }
    dispatch_release(queue);

    if (!got_reply) {
        return was_canceled ? SEMEL_XPC_ERR_CANCELED : SEMEL_XPC_ERR_TIMEOUT;
    }

    if (reply == NULL) {
        return was_canceled ? SEMEL_XPC_ERR_CANCELED : SEMEL_XPC_ERR_UNREACHABLE;
    }

    int status = SEMEL_XPC_OK;
    xpc_type_t rtype = xpc_get_type(reply);
    if (rtype == XPC_TYPE_ERROR) {
        if (was_canceled) {
            status = SEMEL_XPC_ERR_CANCELED;
        } else if (reply == XPC_ERROR_PEER_CODE_SIGNING_REQUIREMENT) {
            status = SEMEL_XPC_ERR_REQUIREMENT_REJECTED;
        } else {
            status = SEMEL_XPC_ERR_UNREACHABLE;
        }
    } else if (rtype != XPC_TYPE_DICTIONARY) {
        status = SEMEL_XPC_ERR_PROTOCOL;
    } else {
        uint64_t version = xpc_dictionary_get_uint64(reply, "protocol_version");
        size_t data_len = 0;
        const void *data = xpc_dictionary_get_data(reply, "payload", &data_len);
        if (version != SEMEL_XPC_PROTOCOL_VERSION || data == NULL || data_len == 0 || data_len > SEMEL_XPC_MAX_BYTES) {
            status = SEMEL_XPC_ERR_PROTOCOL;
        } else {
            uint8_t *copy = (uint8_t *)malloc(data_len);
            if (copy == NULL) {
                status = SEMEL_XPC_ERR_ALLOC;
            } else {
                memcpy(copy, data, data_len);
                *out_payload = copy;
                *out_len = data_len;
            }
        }
    }

    xpc_release(reply);
    return status;
}

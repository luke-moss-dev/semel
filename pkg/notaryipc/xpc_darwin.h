#ifndef SEMEL_NOTARY_XPC_DARWIN_H
#define SEMEL_NOTARY_XPC_DARWIN_H

#include <stddef.h>
#include <stdint.h>

enum semel_xpc_status {
    SEMEL_XPC_OK = 0,
    SEMEL_XPC_ERR_INVALID_ARG = 1,
    SEMEL_XPC_ERR_REQUIREMENT_REJECTED = 2,
    SEMEL_XPC_ERR_UNREACHABLE = 3,
    SEMEL_XPC_ERR_TIMEOUT = 4,
    SEMEL_XPC_ERR_PROTOCOL = 5,
    SEMEL_XPC_ERR_ALLOC = 6,
    SEMEL_XPC_ERR_CANCELED = 7
};

typedef struct semel_xpc_call semel_xpc_call_t;

// Allocates a cancelable XPC call handle owned by the caller until semel_xpc_call_release.
semel_xpc_call_t *semel_xpc_call_new(void);

// Thread-safely cancels an in-flight or pending XPC call.
void semel_xpc_call_cancel(semel_xpc_call_t *call);

// Releases the caller's reference to the XPC call handle.
void semel_xpc_call_release(semel_xpc_call_t *call);

// Sends one NotaryRPC v1 frame (protocol_version=1, payload=UTF-8 JSON <= 65536 bytes)
// to a Mach service enforcing the supplied XPC peer code-signing requirement.
// On SEMEL_XPC_OK, *out_payload is heap-allocated and must be freed by the caller.
int semel_xpc_send_mach(
    semel_xpc_call_t *call,
    const char *service_name,
    const char *peer_requirement,
    const uint8_t *req_payload,
    size_t req_len,
    uint64_t timeout_ms,
    uint8_t **out_payload,
    size_t *out_len
);

#endif

// Mach ports, messages, memory and semaphores, as programs on a Mac see them.
// Written from the documented interface; the numbers are the ABI.
#pragma once
#include <gw/call.h>
#include <stddef.h>
#include <stdint.h>

typedef int kern_return_t;
typedef unsigned boolean_t, natural_t;
typedef natural_t mach_port_name_t, mach_port_t, mach_port_right_t, mach_port_type_t, mach_port_urefs_t, mach_port_seqno_t,
    mach_port_mscount_t, mach_port_msgcount_t, mach_port_rights_t;
typedef int mach_port_delta_t;
typedef mach_port_t *mach_port_name_array_t;
typedef mach_port_t task_t, semaphore_t, ipc_space_t;
typedef int *mach_port_info_t;
typedef int mach_port_flavor_t;
typedef unsigned mach_msg_type_number_t, mach_msg_type_name_t, mach_msg_bits_t, mach_msg_size_t, mach_msg_timeout_t;
typedef int mach_msg_id_t, mach_msg_option_t;
typedef kern_return_t mach_msg_return_t;
typedef uint64_t mach_port_context_t, vm_address_t, vm_size_t;

enum {
  KERN_SUCCESS = 0,
  KERN_INVALID_ADDRESS = 1,
  KERN_NO_SPACE = 3,
  KERN_INVALID_ARGUMENT = 4,
  KERN_FAILURE = 5,
  KERN_RESOURCE_SHORTAGE = 6,
  KERN_NAME_EXISTS = 0xd,
  KERN_ALREADY_IN_SET = 0xb,
  KERN_NOT_IN_SET = 0xc,
  KERN_ABORTED = 0xe,
  KERN_INVALID_NAME = 0xf,
  KERN_INVALID_TASK = 0x10,
  KERN_INVALID_RIGHT = 0x11,
  KERN_INVALID_VALUE = 0x12,
  KERN_UREFS_OVERFLOW = 0x13,
  KERN_INVALID_CAPABILITY = 0x14,
  KERN_RIGHT_EXISTS = 0x15,
  KERN_TERMINATED = 0x25,
  KERN_OPERATION_TIMED_OUT = 0x31,
};

#define MACH_PORT_NULL 0u
#define MACH_PORT_DEAD (~0u)
#define MACH_PORT_VALID(n) ((n) != MACH_PORT_NULL && (n) != MACH_PORT_DEAD)
enum { MACH_PORT_RIGHT_SEND, MACH_PORT_RIGHT_RECEIVE, MACH_PORT_RIGHT_SEND_ONCE, MACH_PORT_RIGHT_PORT_SET, MACH_PORT_RIGHT_DEAD_NAME };
#define MACH_PORT_TYPE(right) (1u << ((right) + 16))
enum { MACH_PORT_LIMITS_INFO = 1, MACH_PORT_RECEIVE_STATUS = 2 };
enum { MACH_PORT_LIMITS_INFO_COUNT = 1, MACH_PORT_RECEIVE_STATUS_COUNT = 10 };
typedef struct { mach_port_msgcount_t mpl_qlimit; } mach_port_limits_t;
typedef struct {
  mach_port_rights_t mps_pset;
  mach_port_seqno_t mps_seqno;
  mach_port_mscount_t mps_mscount;
  mach_port_msgcount_t mps_qlimit, mps_msgcount;
  mach_port_rights_t mps_sorights;
  boolean_t mps_srights, mps_pdrequest, mps_nsrequest;
  natural_t mps_flags;
} mach_port_status_t;
enum { MPO_CONTEXT_AS_GUARD = 1, MPO_QLIMIT = 2, MPO_INSERT_SEND_RIGHT = 0x10, MPO_STRICT = 0x20 };
typedef struct {
  uint32_t flags;
  mach_port_limits_t mpl;
  uint64_t reserved[2];
} mach_port_options_t;

enum {
  MACH_MSG_TYPE_MOVE_RECEIVE = 16,
  MACH_MSG_TYPE_MOVE_SEND,
  MACH_MSG_TYPE_MOVE_SEND_ONCE,
  MACH_MSG_TYPE_COPY_SEND,
  MACH_MSG_TYPE_MAKE_SEND,
  MACH_MSG_TYPE_MAKE_SEND_ONCE,
};
#define MACH_MSG_TYPE_PORT_RECEIVE MACH_MSG_TYPE_MOVE_RECEIVE
#define MACH_MSG_TYPE_PORT_SEND MACH_MSG_TYPE_MOVE_SEND
#define MACH_MSG_TYPE_PORT_SEND_ONCE MACH_MSG_TYPE_MOVE_SEND_ONCE

#define MACH_MSGH_BITS(remote, local) ((remote) | (local) << 8)
#define MACH_MSGH_BITS_COMPLEX 0x80000000u
typedef struct {
  mach_msg_bits_t msgh_bits;
  mach_msg_size_t msgh_size;
  mach_port_t msgh_remote_port, msgh_local_port;
  mach_port_name_t msgh_voucher_port;
  mach_msg_id_t msgh_id;
} mach_msg_header_t;
typedef struct { mach_msg_size_t msgh_descriptor_count; } mach_msg_body_t;

enum { MACH_MSG_PORT_DESCRIPTOR, MACH_MSG_OOL_DESCRIPTOR, MACH_MSG_OOL_PORTS_DESCRIPTOR, MACH_MSG_OOL_VOLATILE_DESCRIPTOR };
enum { MACH_MSG_PHYSICAL_COPY, MACH_MSG_VIRTUAL_COPY };
#pragma pack(push, 4)
typedef struct {
  mach_port_t name;
  uint32_t pad1;
  unsigned pad2 : 16, disposition : 8, type : 8;
} mach_msg_port_descriptor_t;
typedef struct {
  void *address;
  unsigned deallocate : 8, copy : 8, pad1 : 8, type : 8;
  mach_msg_size_t size;
} mach_msg_ool_descriptor_t;
typedef struct {
  void *address;
  unsigned deallocate : 8, copy : 8, disposition : 8, type : 8;
  mach_msg_size_t count;
} mach_msg_ool_ports_descriptor_t;
#pragma pack(pop)

typedef struct { unsigned val[2]; } security_token_t;
typedef struct { unsigned val[8]; } audit_token_t;
typedef struct {
  unsigned msgh_trailer_type;
  mach_msg_size_t msgh_trailer_size;
  mach_port_seqno_t msgh_seqno;
  security_token_t msgh_sender;
  audit_token_t msgh_audit;
} mach_msg_audit_trailer_t;
typedef struct {
  mach_msg_audit_trailer_t audit;
  uint64_t rest[2];
} __attribute__((packed, aligned(4))) mach_msg_max_trailer_t;
#define MACH_MSG_TRAILER_FORMAT_0 0
#define MACH_RCV_TRAILER_SEQNO 1
#define MACH_RCV_TRAILER_AUDIT 3
#define MACH_RCV_TRAILER_TYPE(x) (((x) & 0xf) << 28)
#define MACH_RCV_TRAILER_ELEMENTS(x) (((x) & 0xf) << 24)

#define MACH_SEND_MSG 0x1
#define MACH_RCV_MSG 0x2
#define MACH_RCV_LARGE 0x4
#define MACH_SEND_TIMEOUT 0x10
#define MACH_SEND_INTERRUPT 0x40
#define MACH_RCV_TIMEOUT 0x100
#define MACH_RCV_INTERRUPT 0x400

#define MACH_MSG_SUCCESS 0
#define MACH_SEND_INVALID_DATA 0x10000002
#define MACH_SEND_INVALID_DEST 0x10000003
#define MACH_SEND_TIMED_OUT 0x10000004
#define MACH_SEND_INTERRUPTED 0x10000007
#define MACH_SEND_MSG_TOO_SMALL 0x10000008
#define MACH_SEND_INVALID_REPLY 0x10000009
#define MACH_SEND_INVALID_RIGHT 0x1000000a
#define MACH_SEND_INVALID_MEMORY 0x1000000c
#define MACH_SEND_NO_BUFFER 0x1000000d
#define MACH_SEND_INVALID_TYPE 0x1000000f
#define MACH_SEND_INVALID_HEADER 0x10000010
#define MACH_RCV_INVALID_NAME 0x10004002
#define MACH_RCV_TIMED_OUT 0x10004003
#define MACH_RCV_TOO_LARGE 0x10004004
#define MACH_RCV_INTERRUPTED 0x10004005
#define MACH_RCV_PORT_CHANGED 0x10004006
#define MACH_RCV_INVALID_DATA 0x10004008

extern mach_port_t mach_task_self_ GW_CALL(task_self);
#define mach_task_self() mach_task_self_
mach_port_t mach_host_self(void) GW_CALL(host_self);
mach_port_t mach_thread_self(void) GW_CALL(thread_self);
mach_msg_return_t mach_msg(mach_msg_header_t *, mach_msg_option_t, mach_msg_size_t, mach_msg_size_t, mach_port_t,
                           mach_msg_timeout_t, mach_port_t) GW_CALL(mach_msg);

kern_return_t mach_port_allocate(task_t, mach_port_right_t, mach_port_t *) GW_CALL(port_allocate);
kern_return_t mach_port_deallocate(task_t, mach_port_t) GW_CALL(port_deallocate);
kern_return_t mach_port_mod_refs(task_t, mach_port_t, mach_port_right_t, mach_port_delta_t) GW_CALL(port_mod_refs);
kern_return_t mach_port_get_refs(task_t, mach_port_t, mach_port_right_t, mach_port_urefs_t *) GW_CALL(port_get_refs);
kern_return_t mach_port_type(task_t, mach_port_t, mach_port_type_t *) GW_CALL(port_type);
kern_return_t mach_port_insert_right(task_t, mach_port_t, mach_port_t, mach_msg_type_name_t) GW_CALL(port_insert_right);
kern_return_t mach_port_extract_right(task_t, mach_port_t, mach_msg_type_name_t, mach_port_t *, mach_msg_type_name_t *)
    GW_CALL(port_extract_right);
kern_return_t mach_port_get_attributes(task_t, mach_port_t, mach_port_flavor_t, mach_port_info_t, mach_msg_type_number_t *)
    GW_CALL(port_get_attributes);
kern_return_t mach_port_set_attributes(task_t, mach_port_t, mach_port_flavor_t, mach_port_info_t, mach_msg_type_number_t)
    GW_CALL(port_set_attributes);
kern_return_t mach_port_insert_member(task_t, mach_port_t, mach_port_t) GW_CALL(port_insert_member);
kern_return_t mach_port_extract_member(task_t, mach_port_t, mach_port_t) GW_CALL(port_extract_member);
kern_return_t mach_port_move_member(task_t, mach_port_t, mach_port_t) GW_CALL(port_move_member);
kern_return_t mach_port_get_set_status(task_t, mach_port_t, mach_port_name_array_t *, mach_msg_type_number_t *)
    GW_CALL(port_get_set_status);
kern_return_t mach_port_construct(task_t, mach_port_options_t *, mach_port_context_t, mach_port_t *) GW_CALL(port_construct);
kern_return_t mach_port_destruct(task_t, mach_port_t, mach_port_delta_t, mach_port_context_t) GW_CALL(port_destruct);
kern_return_t mach_port_guard(task_t, mach_port_t, mach_port_context_t, boolean_t) GW_CALL(port_guard);
kern_return_t mach_port_unguard(task_t, mach_port_t, mach_port_context_t) GW_CALL(port_unguard);
kern_return_t mach_port_get_context(task_t, mach_port_t, mach_port_context_t *) GW_CALL(port_get_context);
kern_return_t mach_port_set_context(task_t, mach_port_t, mach_port_context_t) GW_CALL(port_set_context);
kern_return_t mach_port_request_notification(task_t, mach_port_t, mach_msg_id_t, mach_port_mscount_t, mach_port_t,
                                             mach_msg_type_name_t, mach_port_t *) GW_CALL(port_request_notification);

kern_return_t pid_for_task(mach_port_t, int *) GW_CALL(pid_for_task);
#define TASK_BOOTSTRAP_PORT 4
kern_return_t task_get_special_port(task_t, int, mach_port_t *) GW_CALL(task_get_special_port);
kern_return_t task_set_special_port(task_t, int, mach_port_t) GW_CALL(task_set_special_port);

#define VM_FLAGS_FIXED 0
#define VM_FLAGS_ANYWHERE 1
kern_return_t vm_allocate(task_t, vm_address_t *, vm_size_t, int) GW_CALL(vm_allocate);
kern_return_t vm_deallocate(task_t, vm_address_t, vm_size_t) GW_CALL(vm_deallocate);

typedef struct { unsigned tv_sec; int tv_nsec; } mach_timespec_t;
#define SYNC_POLICY_FIFO 0
kern_return_t semaphore_create(task_t, semaphore_t *, int, int) GW_CALL(semaphore_create);
kern_return_t semaphore_destroy(task_t, semaphore_t) GW_CALL(semaphore_destroy);

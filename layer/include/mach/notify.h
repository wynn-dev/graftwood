#pragma once
#include <mach/mach.h>
#define MACH_NOTIFY_PORT_DELETED 65
#define MACH_NOTIFY_PORT_DESTROYED 69
#define MACH_NOTIFY_NO_SENDERS 70
#define MACH_NOTIFY_SEND_ONCE 71
#define MACH_NOTIFY_DEAD_NAME 72
typedef struct { unsigned char v[8]; } NDR_record_t;
typedef struct {
  mach_msg_header_t not_header;
  NDR_record_t NDR;
  mach_port_name_t not_port;
  mach_msg_max_trailer_t trailer;
} mach_dead_name_notification_t, mach_port_deleted_notification_t;
typedef struct {
  mach_msg_header_t not_header;
  NDR_record_t NDR;
  mach_msg_type_number_t not_count;
  mach_msg_max_trailer_t trailer;
} mach_no_senders_notification_t;
typedef struct {
  mach_msg_header_t not_header;
  mach_msg_body_t not_body;
  mach_msg_port_descriptor_t not_port;
  mach_msg_max_trailer_t trailer;
} mach_port_destroyed_notification_t;

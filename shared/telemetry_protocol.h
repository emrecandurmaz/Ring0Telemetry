#pragma once

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <windows.h>
#endif

#define RING0_DEVICE_NAME      L"\\Device\\Ring0Telemetry"
#define RING0_SYMLINK_NAME     L"\\DosDevices\\Ring0Telemetry"
#define RING0_USER_PATH        L"\\\\.\\Ring0Telemetry"

#define IOCTL_RING0_FETCH_EVENTS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS)

#define EVT_HANDLE_CREATE      1
#define EVT_HANDLE_DUPLICATE   2
#define EVT_PROCESS_CREATE     3
#define EVT_PROCESS_EXIT       4

#define MASK_VM_OPERATION      0x0008
#define MASK_VM_READ           0x0010
#define MASK_VM_WRITE          0x0020
#define MASK_CREATE_THREAD     0x0002
#define MASK_DUP_HANDLE        0x0040

#pragma pack(push, 1)
typedef struct _TELEMETRY_EVENT {
    UINT64 Timestamp;
    UINT32 SourcePid;
    UINT32 TargetPid;
    UINT32 DesiredAccess;
    UINT32 OperationType;
    CHAR   SourceName[16];
} TELEMETRY_EVENT, *PTELEMETRY_EVENT;
#pragma pack(pop)
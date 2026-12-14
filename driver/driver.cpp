#include <ntddk.h>
#include "../shared/telemetry_protocol.h"

#define RING_BUFFER_CAPACITY 4096

extern "C" NTKERNELAPI PCHAR PsGetProcessImageFileName(PEPROCESS Process);

static PVOID           g_ObRegistrationHandle = nullptr;
static BOOLEAN         g_ProcessNotifyActive  = FALSE;
static KSPIN_LOCK      g_RingLock;
static TELEMETRY_EVENT g_RingBuffer[RING_BUFFER_CAPACITY];
static ULONG           g_Head  = 0;
static ULONG           g_Tail  = 0;
static ULONG           g_Count = 0;

static VOID PushTelemetryEvent(const TELEMETRY_EVENT* Event) {
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_RingLock, &oldIrql);

    g_RingBuffer[g_Head] = *Event;
    g_Head = (g_Head + 1) % RING_BUFFER_CAPACITY;

    if (g_Count == RING_BUFFER_CAPACITY) {
        g_Tail = (g_Tail + 1) % RING_BUFFER_CAPACITY;
    } else {
        g_Count++;
    }

    KeReleaseSpinLock(&g_RingLock, oldIrql);
}

static ULONG PopTelemetryEvents(PTELEMETRY_EVENT OutBuffer, ULONG MaxEvents) {
    KIRQL oldIrql;
    ULONG popped = 0;

    KeAcquireSpinLock(&g_RingLock, &oldIrql);

    while (popped < MaxEvents && g_Count > 0) {
        OutBuffer[popped++] = g_RingBuffer[g_Tail];
        g_Tail = (g_Tail + 1) % RING_BUFFER_CAPACITY;
        g_Count--;
    }

    KeReleaseSpinLock(&g_RingLock, oldIrql);
    return popped;
}

static VOID CaptureProcessName(PEPROCESS Process, CHAR Dest[16]) {
    RtlZeroMemory(Dest, 16);
    if (!Process) return;
    PCHAR imgName = PsGetProcessImageFileName(Process);
    if (imgName) {
        RtlCopyMemory(Dest, imgName, 15);
    }
}

static OB_PREOP_CALLBACK_STATUS PreObProcessCallback(
    PVOID RegistrationContext,
    POB_PRE_OPERATION_INFORMATION OperationInfo
) {
    UNREFERENCED_PARAMETER(RegistrationContext);

    if (OperationInfo->ObjectType != *PsProcessType || OperationInfo->KernelHandle) {
        return OB_PREOP_SUCCESS;
    }

    PEPROCESS srcProc = PsGetCurrentProcess();
    PEPROCESS dstProc = (PEPROCESS)OperationInfo->Object;

    ULONG srcPid = HandleToULong(PsGetCurrentProcessId());
    ULONG dstPid = HandleToULong(PsGetProcessId(dstProc));

    if (srcPid <= 4 || srcPid == dstPid) {
        return OB_PREOP_SUCCESS;
    }

    TELEMETRY_EVENT evt = {};
    LARGE_INTEGER now;
    KeQuerySystemTimePrecise(&now);

    evt.Timestamp = (UINT64)now.QuadPart;
    evt.SourcePid = srcPid;
    evt.TargetPid = dstPid;

    if (OperationInfo->Operation == OB_OPERATION_HANDLE_CREATE) {
        evt.OperationType = EVT_HANDLE_CREATE;
        evt.DesiredAccess = OperationInfo->Parameters->CreateHandleInformation.DesiredAccess;
    } else {
        evt.OperationType = EVT_HANDLE_DUPLICATE;
        evt.DesiredAccess = OperationInfo->Parameters->DuplicateHandleInformation.DesiredAccess;
    }

    CaptureProcessName(srcProc, evt.SourceName);
    PushTelemetryEvent(&evt);

    return OB_PREOP_SUCCESS;
}

static VOID ProcessNotifyCallback(
    PEPROCESS Process,
    HANDLE ProcessId,
    PPS_CREATE_NOTIFY_INFO CreateInfo
) {
    TELEMETRY_EVENT evt = {};
    LARGE_INTEGER now;
    KeQuerySystemTimePrecise(&now);

    evt.Timestamp = (UINT64)now.QuadPart;

    if (CreateInfo) {
        evt.OperationType = EVT_PROCESS_CREATE;
        evt.SourcePid     = HandleToULong(CreateInfo->ParentProcessId);
        evt.TargetPid     = HandleToULong(ProcessId);
        CaptureProcessName(Process, evt.SourceName);
    } else {
        evt.OperationType = EVT_PROCESS_EXIT;
        evt.SourcePid     = HandleToULong(ProcessId);
        evt.TargetPid     = 0;
        CaptureProcessName(Process, evt.SourceName);
    }

    PushTelemetryEvent(&evt);
}

static NTSTATUS DispatchCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS DispatchDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    UNREFERENCED_PARAMETER(DeviceObject);

    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR info = 0;

    if (stack->Parameters.DeviceIoControl.IoControlCode == IOCTL_RING0_FETCH_EVENTS) {
        ULONG outLen = stack->Parameters.DeviceIoControl.OutputBufferLength;
        ULONG maxEvents = outLen / sizeof(TELEMETRY_EVENT);

        if (maxEvents == 0) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            PTELEMETRY_EVENT outBuf = (PTELEMETRY_EVENT)Irp->AssociatedIrp.SystemBuffer;
            ULONG count = PopTelemetryEvents(outBuf, maxEvents);
            info = count * sizeof(TELEMETRY_EVENT);
            status = STATUS_SUCCESS;
        }
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static VOID DriverUnload(PDRIVER_OBJECT DriverObject) {
    if (g_ObRegistrationHandle) {
        ObUnRegisterCallbacks(g_ObRegistrationHandle);
        g_ObRegistrationHandle = nullptr;
    }

    if (g_ProcessNotifyActive) {
        PsSetCreateProcessNotifyRoutineEx(ProcessNotifyCallback, TRUE);
        g_ProcessNotifyActive = FALSE;
    }

    UNICODE_STRING symLink = RTL_CONSTANT_STRING(RING0_SYMLINK_NAME);
    IoDeleteSymbolicLink(&symLink);

    if (DriverObject->DeviceObject) {
        IoDeleteDevice(DriverObject->DeviceObject);
    }
}

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    UNREFERENCED_PARAMETER(RegistryPath);

    KeInitializeSpinLock(&g_RingLock);

    UNICODE_STRING devName = RTL_CONSTANT_STRING(RING0_DEVICE_NAME);
    UNICODE_STRING symLink = RTL_CONSTANT_STRING(RING0_SYMLINK_NAME);
    PDEVICE_OBJECT devObj  = nullptr;

    NTSTATUS status = IoCreateDevice(
        DriverObject,
        0,
        &devName,
        FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN,
        FALSE,
        &devObj
    );
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = IoCreateSymbolicLink(&symLink, &devName);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(devObj);
        return status;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE]         = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]          = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchDeviceControl;
    DriverObject->DriverUnload                         = DriverUnload;

    status = PsSetCreateProcessNotifyRoutineEx(ProcessNotifyCallback, FALSE);
    if (NT_SUCCESS(status)) {
        g_ProcessNotifyActive = TRUE;
    }

    OB_OPERATION_REGISTRATION opReg = {};
    opReg.ObjectType   = PsProcessType;
    opReg.Operations   = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    opReg.PreOperation = PreObProcessCallback;

    OB_CALLBACK_REGISTRATION cbReg = {};
    cbReg.Version                    = OB_FLT_REGISTRATION_VERSION;
    cbReg.OperationRegistrationCount = 1;
    cbReg.Altitude                   = RTL_CONSTANT_STRING(L"385200");
    cbReg.OperationRegistration      = &opReg;

    status = ObRegisterCallbacks(&cbReg, &g_ObRegistrationHandle);
    if (!NT_SUCCESS(status)) {
        DriverUnload(DriverObject);
        return status;
    }

    devObj->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}
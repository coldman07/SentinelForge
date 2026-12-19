// SPDX-License-Identifier: Apache-2.0
// Optional read-only kernel image telemetry. No device, IOCTL or policy hooks.
#include <ntddk.h>
#include <TraceLoggingProvider.h>

TRACELOGGING_DEFINE_PROVIDER(
    ImageProvider, "SentinelForge-Kernel-Image",
    (0x5714ef98, 0xc13d, 0x48d0, 0x94, 0xe3, 0x1a, 0x27, 0x1f, 0x7d, 0xc1, 0x92));

DRIVER_INITIALIZE DriverEntry;
static DRIVER_UNLOAD Unload;

static VOID ImageLoaded(
    _In_opt_ PUNICODE_STRING FullImageName,
    _In_ HANDLE ProcessId,
    _In_ PIMAGE_INFO ImageInfo)
{
    UNREFERENCED_PARAMETER(ProcessId);
    // Load-image callbacks may run under an OS lock. Avoid file I/O, allocation,
    // name resolution and waits. Capture only kernel images and no addresses.
    if (!ImageInfo->SystemModeImage || !TraceLoggingProviderEnabled(ImageProvider, 4, 1)) {
        return;
    }
    WCHAR path[512];
    USHORT bytes = 0;
    BOOLEAN truncated = FALSE;
    if (FullImageName && FullImageName->Buffer) {
        bytes = min(FullImageName->Length, FullImageName->MaximumLength);
        if (bytes > sizeof(path) - sizeof(WCHAR)) {
            bytes = sizeof(path) - sizeof(WCHAR);
            truncated = TRUE;
        }
        RtlCopyMemory(path, FullImageName->Buffer, bytes);
    }
    path[bytes / sizeof(WCHAR)] = L'\0';
    TraceLoggingWrite(ImageProvider, "KernelImageLoad",
        TraceLoggingLevel(4), TraceLoggingKeyword(1),
        TraceLoggingWideString(path, "Path"),
        TraceLoggingUInt32((ULONG)truncated, "Truncated"));
}

_Use_decl_annotations_
static VOID Unload(PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
    // Removal waits for callbacks already in progress.
    PsRemoveLoadImageNotifyRoutine(ImageLoaded);
    TraceLoggingUnregister(ImageProvider);
}

_Use_decl_annotations_
NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);
    NTSTATUS status = TraceLoggingRegister(ImageProvider);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = PsSetLoadImageNotifyRoutine(ImageLoaded);
    if (!NT_SUCCESS(status)) {
        TraceLoggingUnregister(ImageProvider);
        return status;
    }
    DriverObject->DriverUnload = Unload;
    return STATUS_SUCCESS;
}

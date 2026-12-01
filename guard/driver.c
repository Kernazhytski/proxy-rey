#include <ntifs.h>
#define NDIS630 1
#include <ndis.h>
#include <fwpsk.h>
#include <fwpmk.h>
#include "policy.h"
#include "keys.h"

#define NODE_TAG 'nRyP'
#define BUCKETS 1024
typedef struct PROCESS_NODE {
    LIST_ENTRY link;
    HANDLE pid;
    UINT64 created;
    LONG references;
    struct PROCESS_NODE *parent;
    UINT64 policyId;
    LONG64 generation;
    BOOLEAN cachedDeny;
    PR_PROCESS_PATH name;
    WCHAR text[1];
} PROCESS_NODE;

static LIST_ENTRY nodes[BUCKETS];
static KSPIN_LOCK lock;
static UINT32 callouts[RTL_NUMBER_OF(PrCallouts)];
static BOOLEAN watching;
static volatile LONG64 filterGeneration;

static LIST_ENTRY *Bucket(HANDLE pid) { return nodes + (((ULONG_PTR)pid >> 2) % BUCKETS); }

static PROCESS_NODE *FindLocked(HANDLE pid)
{
    LIST_ENTRY *head = Bucket(pid), *p;
    for (p = head->Flink; p != head; p = p->Flink) {
        PROCESS_NODE *node = CONTAINING_RECORD(p, PROCESS_NODE, link);
        if (node->pid == pid) return node;
    }
    return NULL;
}

static PROCESS_NODE *ReferenceNode(HANDLE pid)
{
    KIRQL irql;
    PROCESS_NODE *node;
    KeAcquireSpinLock(&lock, &irql);
    node = FindLocked(pid);
    if (node) InterlockedIncrement(&node->references);
    KeReleaseSpinLock(&lock, irql);
    return node;
}

static void ReleaseNode(PROCESS_NODE *node)
{
    while (node && InterlockedDecrement(&node->references) == 0) {
        PROCESS_NODE *parent = node->parent;
        ExFreePoolWithTag(node, NODE_TAG);
        node = parent;
    }
}

static void NTAPI ProcessChanged(PEPROCESS process, HANDLE pid, PPS_CREATE_NOTIFY_INFO create)
{
    KIRQL irql;
    PROCESS_NODE *node;
    if (!create) {
        KeAcquireSpinLock(&lock, &irql);
        node = FindLocked(pid);
        if (node) RemoveEntryList(&node->link);
        KeReleaseSpinLock(&lock, irql);
        ReleaseNode(node);
        return;
    }
    POBJECT_NAME_INFORMATION full = NULL;
    UNICODE_STRING upper = {0};
    /* Resolve from the image file object, independently of command line,
       working directory and the spelling used by CreateProcess. */
    if (create->FileObject && NT_SUCCESS(IoQueryFileDosDeviceName(create->FileObject, &full))) {
        UNICODE_STRING path = full->Name;
        if (path.Length >= 4 * sizeof(WCHAR) &&
            RtlCompareMemory(path.Buffer, L"\\??\\", 4 * sizeof(WCHAR)) == 4 * sizeof(WCHAR)) {
            path.Buffer += 4;
            path.Length -= 4 * sizeof(WCHAR);
            path.MaximumLength = path.Length;
        }
        if (path.Length >= 3 * sizeof(WCHAR) && path.Buffer[1] == L':' && path.Buffer[2] == L'\\')
            RtlUpcaseUnicodeString(&upper, &path, TRUE);
    }
    if (full) ExFreePool(full);
    node = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*node) + upper.Length, NODE_TAG);
    if (node) {
        node->pid = pid;
        node->created = (UINT64)PsGetProcessCreateTimeQuadPart(process);
        node->references = 1;
        node->name.path = node->text;
        node->name.chars = upper.Length / sizeof(WCHAR);
        if (upper.Length) RtlCopyMemory(node->text, upper.Buffer, upper.Length);
        node->name.completeRoot = (ULONG_PTR)create->ParentProcessId <= 4;
        KeAcquireSpinLock(&lock, &irql);
        node->parent = FindLocked(create->ParentProcessId);
        if (node->parent) {
            InterlockedIncrement(&node->parent->references);
            node->name.parent = &node->parent->name;
        }
        InsertHeadList(Bucket(pid), &node->link);
        KeReleaseSpinLock(&lock, irql);
    }
    if (upper.Buffer) RtlFreeUnicodeString(&upper);
}

static void NTAPI Classify(const FWPS_INCOMING_VALUES0 *values,
    const FWPS_INCOMING_METADATA_VALUES0 *metadata, void *layerData,
    const FWPS_FILTER0 *filter, UINT64 flow, FWPS_CLASSIFY_OUT0 *out)
{
    int deny = 1;
    UNREFERENCED_PARAMETER(values); UNREFERENCED_PARAMETER(layerData); UNREFERENCED_PARAMETER(flow);
    if (filter->providerContext && filter->providerContext->type == FWPM_GENERAL_CONTEXT &&
        filter->providerContext->dataBuffer && filter->providerContext->dataBuffer->size == sizeof(PR_BROKER)) {
        const PR_BROKER *broker = (const PR_BROKER *)filter->providerContext->dataBuffer->data;
        if (broker->magic == PR_BROKER_MAGIC) {
            BOOLEAN same = FALSE;
            if (FWPS_IS_METADATA_FIELD_PRESENT(metadata, FWPS_METADATA_FIELD_PROCESS_ID) && metadata->processId == broker->pid) {
                PROCESS_NODE *owner = ReferenceNode((HANDLE)(ULONG_PTR)broker->pid);
                same = owner && owner->created == broker->created;
                ReleaseNode(owner);
            }
            if (out->rights & FWPS_RIGHT_ACTION_WRITE) out->actionType = same ? FWP_ACTION_PERMIT : FWP_ACTION_CONTINUE;
            return;
        }
    }
    if (filter->providerContext && filter->providerContext->type == FWPM_GENERAL_CONTEXT &&
        filter->providerContext->dataBuffer && FWPS_IS_METADATA_FIELD_PRESENT(metadata, FWPS_METADATA_FIELD_PROCESS_ID)) {
        const FWP_BYTE_BLOB *bytes = filter->providerContext->dataBuffer;
        PROCESS_NODE *node = ReferenceNode((HANDLE)(ULONG_PTR)metadata->processId);
        if (node) {
            KIRQL irql;
            UINT64 id = filter->providerContext->providerContextId;
            LONG64 generation = InterlockedCompareExchange64(&filterGeneration, 0, 0);
            KeAcquireSpinLock(&lock, &irql);
            BOOLEAN cached = id != 0 && node->policyId == id && node->generation == generation;
            if (cached) deny = node->cachedDeny;
            KeReleaseSpinLock(&lock, irql);
            if (!cached) {
                deny = PrProtected((const PR_POLICY *)bytes->data, bytes->size, &node->name);
                KeAcquireSpinLock(&lock, &irql);
                node->policyId = id;
                node->generation = generation;
                node->cachedDeny = (BOOLEAN)deny;
                KeReleaseSpinLock(&lock, irql);
            }
            ReleaseNode(node);
        }
    }
    if (deny) {
        out->actionType = FWP_ACTION_BLOCK;
        out->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    } else if (out->rights & FWPS_RIGHT_ACTION_WRITE) {
        out->actionType = FWP_ACTION_CONTINUE;
    }
}

static NTSTATUS NTAPI FilterChanged(FWPS_CALLOUT_NOTIFY_TYPE type, const GUID *key, FWPS_FILTER0 *filter)
{
    UNREFERENCED_PARAMETER(type); UNREFERENCED_PARAMETER(key); UNREFERENCED_PARAMETER(filter);
    InterlockedIncrement64(&filterGeneration);
    return STATUS_SUCCESS;
}

static void Unload(PDRIVER_OBJECT driver)
{
    ULONG i;
    for (i = 0; i < RTL_NUMBER_OF(callouts); ++i) {
        if (callouts[i]) FwpsCalloutUnregisterById0(callouts[i]);
    }
    if (watching) PsSetCreateProcessNotifyRoutineEx(ProcessChanged, TRUE);
    for (i = 0; i < BUCKETS; ++i) {
        while (!IsListEmpty(&nodes[i])) {
            LIST_ENTRY *entry = RemoveHeadList(&nodes[i]);
            ReleaseNode(CONTAINING_RECORD(entry, PROCESS_NODE, link));
        }
    }
    if (driver->DeviceObject) IoDeleteDevice(driver->DeviceObject);
}

DRIVER_INITIALIZE DriverEntry;
NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registryPath)
{
    PDEVICE_OBJECT device;
    ULONG i;
    NTSTATUS status;
    UNREFERENCED_PARAMETER(registryPath);
    KeInitializeSpinLock(&lock);
    for (i = 0; i < BUCKETS; ++i) InitializeListHead(&nodes[i]);
    status = IoCreateDevice(driver, 0, NULL, FILE_DEVICE_NETWORK, FILE_DEVICE_SECURE_OPEN, FALSE, &device);
    if (!NT_SUCCESS(status)) return status;
    status = PsSetCreateProcessNotifyRoutineEx(ProcessChanged, FALSE);
    if (NT_SUCCESS(status)) {
        watching = TRUE;
        for (i = 0; i < RTL_NUMBER_OF(callouts); ++i) {
            FWPS_CALLOUT0 callout = {0};
            callout.calloutKey = PrCallouts[i];
            callout.classifyFn = Classify;
            callout.notifyFn = FilterChanged;
            status = FwpsCalloutRegister0(device, &callout, &callouts[i]);
            if (!NT_SUCCESS(status)) break;
        }
    }
    if (!NT_SUCCESS(status)) { Unload(driver); return status; }
    driver->DriverUnload = Unload;
    device->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}

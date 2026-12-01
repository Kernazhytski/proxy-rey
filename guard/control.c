#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <initguid.h>
#include <fwpmu.h>
#include <iphlpapi.h>
#include <sddl.h>
#include "policy.h"
#include "keys.h"

#define API __declspec(dllexport) DWORD WINAPI
static const GUID *const layers[] = { &FWPM_LAYER_ALE_AUTH_CONNECT_V4, &FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 };

static DWORD Open(HANDLE *engine, BOOL dynamic)
{
    FWPM_SESSION0 session = {0};
    session.displayData.name = L"ProxyRey Kill Switch";
    session.flags = dynamic ? FWPM_SESSION_FLAG_DYNAMIC : 0;
    session.txnWaitTimeoutInMSec = 5000;
    return FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, engine);
}

static DWORD End(HANDLE engine, DWORD status)
{
    if (!status) status = FwpmTransactionCommit0(engine);
    if (status) FwpmTransactionAbort0(engine);
    return status;
}

static GUID Key(const GUID *profile, unsigned char slot)
{
    GUID key = *profile;
    key.Data4[7] ^= slot;
    return key;
}

static DWORD Infrastructure(HANDLE engine, BOOL requireLive)
{
    FWPM_SUBLAYER0 sub = {0};
    sub.subLayerKey = PrSublayer;
    sub.displayData.name = L"ProxyRey Kill Switch";
    sub.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
    sub.weight = 0xfffe;
    DWORD err = FwpmSubLayerAdd0(engine, &sub, NULL);
    if (err && err != FWP_E_ALREADY_EXISTS) return err;
    for (unsigned i = 0; i < ARRAYSIZE(layers); ++i) {
        FWPM_CALLOUT0 callout = {0}, *existing = NULL;
        callout.calloutKey = PrCallouts[i];
        callout.applicableLayer = *layers[i];
        callout.displayData.name = L"ProxyRey process tree";
        callout.flags = FWPM_CALLOUT_FLAG_PERSISTENT | FWPM_CALLOUT_FLAG_USES_PROVIDER_CONTEXT;
        err = FwpmCalloutAdd0(engine, &callout, NULL, NULL);
        if (err && err != FWP_E_ALREADY_EXISTS) return err;
        err = FwpmCalloutGetByKey0(engine, &PrCallouts[i], &existing);
        if (err) return err;
        BOOL ready = (existing->flags & FWPM_CALLOUT_FLAG_REGISTERED) != 0;
        FwpmFreeMemory0((void **)&existing);
        if (requireLive && !ready) return ERROR_SERVICE_NOT_ACTIVE;
    }
    return ERROR_SUCCESS;
}

static DWORD RemovePolicy(HANDLE engine, const GUID *profile)
{
    for (unsigned i = 0; i < ARRAYSIZE(layers)*2; ++i) {
        GUID id = Key(profile, (BYTE)(i + 1));
        DWORD err = FwpmFilterDeleteByKey0(engine, &id);
        if (err && err != FWP_E_FILTER_NOT_FOUND) return err;
    }
    DWORD err = FwpmProviderContextDeleteByKey0(engine, profile);
    return err == FWP_E_PROVIDER_CONTEXT_NOT_FOUND ? ERROR_SUCCESS : err;
}

static DWORD SetPolicy(const GUID *profile, PSECURITY_DESCRIPTOR account, BYTE *policy, DWORD size, BOOL validateOnly, FWP_BYTE_BLOB *testApp)
{
    if (!profile || !account || !IsValidSecurityDescriptor(account) ||
        (size && !PrValid((const PR_POLICY *)policy, size))) return ERROR_INVALID_PARAMETER;
    HANDLE engine = NULL;
    DWORD err = Open(&engine, FALSE);
    if (err) return err;
    err = FwpmTransactionBegin0(engine, 0);
    if (!err) {
        if (size) err = Infrastructure(engine, !validateOnly);
        if (!err) err = RemovePolicy(engine, profile);
        if (!err && size) {
            FWP_BYTE_BLOB data = {size,policy};
            FWPM_PROVIDER_CONTEXT0 context = {0};
            context.providerContextKey = *profile;
            context.displayData.name = L"ProxyRey per-user offline policy";
            context.type = FWPM_GENERAL_CONTEXT;
            context.flags = FWPM_PROVIDER_CONTEXT_FLAG_PERSISTENT;
            context.dataBuffer = &data;
            err = FwpmProviderContextAdd0(engine, &context, NULL, NULL);
        }
        FWP_BYTE_BLOB sd = {GetSecurityDescriptorLength(account), (BYTE *)account};
        FWPM_FILTER_CONDITION0 conditions[2] = {0};
        unsigned userIndex = testApp ? 1 : 0;
        if (testApp) {
            conditions[0].fieldKey = FWPM_CONDITION_ALE_APP_ID;
            conditions[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
            conditions[0].conditionValue.byteBlob = testApp;
        }
        conditions[userIndex].fieldKey = FWPM_CONDITION_ALE_USER_ID;
        conditions[userIndex].conditionValue.type = FWP_SECURITY_DESCRIPTOR_TYPE;
        conditions[userIndex].conditionValue.sd = &sd;
        for (unsigned i = 0; !err && size && i < ARRAYSIZE(layers)*2; ++i) {
            unsigned layer = i % ARRAYSIZE(layers);
            FWPM_FILTER0 filter = {0};
            filter.filterKey = Key(profile, (BYTE)(i+1));
            filter.displayData.name = L"ProxyRey offline guard";
            filter.layerKey = *layers[layer];
            filter.subLayerKey = PrSublayer;
            filter.flags = FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT |
                (i < ARRAYSIZE(layers) ? FWPM_FILTER_FLAG_PERSISTENT : FWPM_FILTER_FLAG_BOOTTIME);
            filter.providerContextKey = *profile;
            filter.action.type = FWP_ACTION_CALLOUT_UNKNOWN;
            filter.action.calloutKey = PrCallouts[layer];
            filter.numFilterConditions = userIndex + 1;
            filter.filterCondition = conditions;
            filter.weight.type = FWP_UINT8;
            filter.weight.uint8 = 2;
            err = FwpmFilterAdd0(engine, &filter, NULL, NULL);
        }
        if (validateOnly) FwpmTransactionAbort0(engine);
        else err = End(engine, err);
    }
    FwpmEngineClose0(engine);
    return err;
}

API PrSetPolicy(const GUID *profile, PSECURITY_DESCRIPTOR account, BYTE *policy, DWORD size)
{
    return SetPolicy(profile, account, policy, size, FALSE, NULL);
}

API PrValidatePolicy(const GUID *profile, PSECURITY_DESCRIPTOR account, BYTE *policy, DWORD size)
{
    return SetPolicy(profile, account, policy, size, TRUE, NULL);
}

/* Find our contexts through filters in our sublayer. User profiles may
 * outlive the account which installed the software. Remove them together. */
API PrRemoveAll(void)
{
    HANDLE engine = NULL, cursor = NULL;
    DWORD err = Open(&engine, FALSE);
    if (err) return err;
    err = FwpmTransactionBegin0(engine, 0);
    if (!err) {
        FWPM_FILTER_ENUM_TEMPLATE0 query = {0};
        query.layerKey = *layers[0];
        query.enumType = FWP_FILTER_ENUM_FULLY_CONTAINED;
        query.actionMask = 0xffffffff;
        err = FwpmFilterCreateEnumHandle0(engine, &query, &cursor);
        while (!err) {
            FWPM_FILTER0 **page = NULL;
            UINT32 count = 0;
            err = FwpmFilterEnum0(engine, cursor, 128, &page, &count);
            for (unsigned i = 0; !err && i < count; ++i) {
                const FWPM_FILTER0 *f = page[i];
                if (RtlCompareMemory(&f->subLayerKey, &PrSublayer, sizeof(GUID)) == sizeof(GUID) &&
                    (f->flags & FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT) &&
                    f->action.type == FWP_ACTION_CALLOUT_UNKNOWN &&
                    RtlCompareMemory(&f->action.calloutKey, &PrCallouts[0], sizeof(GUID)) == sizeof(GUID))
                    err = RemovePolicy(engine, &f->providerContextKey);
            }
            if (page) FwpmFreeMemory0((void **)&page);
            if (count < 128) break;
        }
        if (cursor) FwpmFilterDestroyEnumHandle0(engine, cursor);
        for (unsigned i = 0; !err && i < ARRAYSIZE(layers); ++i) {
            err = FwpmCalloutDeleteByKey0(engine, &PrCallouts[i]);
            if (err == FWP_E_CALLOUT_NOT_FOUND) err = 0;
        }
        if (!err) {
            err = FwpmSubLayerDeleteByKey0(engine, &PrSublayer);
            if (err == FWP_E_SUBLAYER_NOT_FOUND) err = 0;
        }
        err = End(engine, err);
    }
    FwpmEngineClose0(engine);
    return err;
}

/* The non-persistent lease disappears when Windows tears down the core,
 * including TerminateProcess. Permits are soft, confined to our sublayer. */
static DWORD CurrentUserDescriptor(PSECURITY_DESCRIPTOR *account)
{
    HANDLE token;
    DWORD size = 0, err = ERROR_SUCCESS;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return GetLastError();
    GetTokenInformation(token, TokenUser, NULL, 0, &size);
    TOKEN_USER *user = HeapAlloc(GetProcessHeap(), 0, size);
    LPWSTR sid = NULL;
    if (!user) err = ERROR_OUTOFMEMORY;
    else if (!GetTokenInformation(token, TokenUser, user, size, &size) ||
             !ConvertSidToStringSidW(user->User.Sid, &sid)) err = GetLastError();
    if (!err) {
        WCHAR sddl[256];
        lstrcpyW(sddl, L"D:(A;;CC;;;");
        if (lstrlenW(sid) > 240) err = ERROR_INVALID_SID;
        else {
            lstrcatW(sddl, sid);
            lstrcatW(sddl, L")");
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, account, NULL)) err = GetLastError();
        }
    }
    if (sid) LocalFree(sid);
    if (user) HeapFree(GetProcessHeap(), 0, user);
    CloseHandle(token);
    return err;
}

static DWORD BrokerContext(HANDLE engine, GUID *key)
{
    FILETIME born, exited, kernel, user;
    if (!GetProcessTimes(GetCurrentProcess(), &born, &exited, &kernel, &user)) return GetLastError();
    DWORD err = UuidCreate(key);
    if (err && err != RPC_S_UUID_LOCAL_ONLY) return err;
    PR_BROKER broker = {PR_BROKER_MAGIC, GetCurrentProcessId(), (((UINT64)born.dwHighDateTime) << 32) | born.dwLowDateTime};
    FWP_BYTE_BLOB data = { sizeof(broker), (BYTE *)&broker };
    FWPM_PROVIDER_CONTEXT0 context = {0};
    context.providerContextKey = *key;
    context.displayData.name = L"ProxyRey active core process";
    context.type = FWPM_GENERAL_CONTEXT;
    context.dataBuffer = &data;
    return FwpmProviderContextAdd0(engine, &context, NULL, NULL);
}

static DWORD OpenLease(UINT32 ifIndex, HANDLE *lease, BOOL validateOnly)
{
    if (!lease) return ERROR_INVALID_PARAMETER;
    *lease = NULL;
    HANDLE engine = NULL;
    DWORD err = Open(&engine, TRUE);
    if (err) return err;
    NET_LUID luid = {0};
    WCHAR *executable = HeapAlloc(GetProcessHeap(), 0, 32768 * sizeof(WCHAR));
    FWP_BYTE_BLOB *app = NULL;
    PSECURITY_DESCRIPTOR admins = NULL, account = NULL;
    DWORD len = executable ? GetModuleFileNameW(NULL, executable, 32768) : 0;
    if (!len || len >= 32768) err = executable ? ERROR_BAD_PATHNAME : ERROR_OUTOFMEMORY;
    if (!err && ifIndex) err = ConvertInterfaceIndexToLuid(ifIndex, &luid);
    if (!err && ifIndex) err = CurrentUserDescriptor(&account);
    if (!err) err = FwpmGetAppIdFromFileName0(executable, &app);
    if (executable) HeapFree(GetProcessHeap(), 0, executable);
    if (!err && !ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;CC;;;BA)", SDDL_REVISION_1, &admins, NULL)) err = GetLastError();
    if (!err) err = FwpmTransactionBegin0(engine, 0);
    if (!err) {
        FWPM_FILTER_CONDITION0 cond[2] = {0};
        if (validateOnly) err = Infrastructure(engine, FALSE);
        GUID broker = {0};
        if (!err && !ifIndex) err = BrokerContext(engine, &broker);
        FWP_BYTE_BLOB sd = {GetSecurityDescriptorLength(admins), (BYTE *)admins};
        FWP_BYTE_BLOB user = {account ? GetSecurityDescriptorLength(account) : 0, (BYTE *)account};
        for (unsigned i = 0; !err && i < ARRAYSIZE(layers); ++i) {
            FWPM_FILTER0 f = {0};
            f.displayData.name = L"ProxyRey active transport";
            f.layerKey = *layers[i];
            f.subLayerKey = PrSublayer;
            f.action.type = FWP_ACTION_PERMIT;
            f.weight.type = FWP_UINT8; f.weight.uint8 = 12;
            f.filterCondition = cond;
            if (ifIndex) {
                f.numFilterConditions = 2;
                cond[0].fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
                cond[0].conditionValue.type = FWP_UINT64;
                cond[0].conditionValue.uint64 = &luid.Value;
                cond[1].fieldKey = FWPM_CONDITION_ALE_USER_ID;
                cond[1].conditionValue.type = FWP_SECURITY_DESCRIPTOR_TYPE;
                cond[1].conditionValue.sd = &user;
                err = FwpmFilterAdd0(engine, &f, NULL, NULL);
                continue;
            }
            f.flags = FWPM_FILTER_FLAG_HAS_PROVIDER_CONTEXT;
            f.providerContextKey = broker;
            f.action.type = FWP_ACTION_CALLOUT_UNKNOWN;
            f.action.calloutKey = PrCallouts[i];
            f.numFilterConditions = 2;
            cond[0].fieldKey = FWPM_CONDITION_ALE_APP_ID;
            cond[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
            cond[0].conditionValue.byteBlob = app;
            cond[1].fieldKey = FWPM_CONDITION_ALE_USER_ID;
            cond[1].conditionValue.type = FWP_SECURITY_DESCRIPTOR_TYPE;
            cond[1].conditionValue.sd = &sd;
            err = FwpmFilterAdd0(engine, &f, NULL, NULL);
        }
        if (validateOnly) FwpmTransactionAbort0(engine);
        else err = End(engine, err);
    }
    if (admins) LocalFree(admins);
    if (account) LocalFree(account);
    if (app) FwpmFreeMemory0((void **)&app);
    if (err || validateOnly) FwpmEngineClose0(engine);
    else *lease = engine;
    return err;
}

API PrOpenLease(UINT32 ifIndex, HANDLE *lease) { return OpenLease(ifIndex, lease, FALSE); }
API PrCloseLease(HANDLE lease) { return FwpmEngineClose0(lease); }

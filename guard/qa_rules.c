/* Isolated lifetime test, restricted to one disposable EXE and loopback
 * or the public IPv4 check address. Leases live only in the QA sublayer. */
#define PR_QA
#include "control.c"
static const GUID qaFilter = {0x8dd566a0,0x87b2,0x4ed2,{0xaf,0xf2,0xb6,0xc0,0xe2,0x60,0xe9,0x33}};

API PrQaValidateInterface(UINT32 index)
{
    HANDLE unused;
    DWORD err = OpenLease(index, &unused, TRUE);
    return err ? err : OpenLease(0, &unused, TRUE);
}

API PrQaTree(const GUID *profile, const WCHAR *onlyExe, BYTE *policy, DWORD size)
{
    FWP_BYTE_BLOB *app = NULL;
    PSECURITY_DESCRIPTOR account = NULL;
    DWORD err = FwpmGetAppIdFromFileName0(onlyExe, &app);
    if (!err && !app) err = ERROR_INVALID_DATA;
    if (!err && !ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(A;;CC;;;WD)", SDDL_REVISION_1, &account, NULL)) err = GetLastError();
    if (!err) err = SetPolicy(profile, account, policy, size, FALSE, app);
    if (account) LocalFree(account);
    if (app) FwpmFreeMemory0((void **)&app);
    return err;
}

API PrQaSetup(const WCHAR *testExe, BOOL remove)
{
    HANDLE engine = NULL;
    FWP_BYTE_BLOB *app = NULL;
    DWORD err = FwpmGetAppIdFromFileName0(testExe, &app);
    if (!err) err = Open(&engine, FALSE);
    if (!err) err = FwpmTransactionBegin0(engine, 0);
    if (!err) {
        FWPM_SUBLAYER0 sub = {0};
        sub.subLayerKey = PrSublayer;
        sub.displayData.name = L"ProxyRey loopback QA";
        sub.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
        sub.weight = 0xfffe;
        if (!remove) err = FwpmSubLayerAdd0(engine, &sub, NULL);
        for (unsigned i = 0; !err && i < 6; ++i) {
            FWPM_FILTER0 f = {0};
            f.filterKey = Key(&qaFilter, (BYTE)i);
            if (remove) {
                err = FwpmFilterDeleteByKey0(engine, &f.filterKey);
                if (err == FWP_E_FILTER_NOT_FOUND) err = 0;
                continue;
            }
            f.subLayerKey = PrSublayer;
            f.displayData.name = L"ProxyRey QA disposable loopback probe";
            BOOL v6 = i == 1 || i == 3;
            f.layerKey = *layers[v6 ? 1 : 0];
            f.flags = (i < 2 || i == 4) ? FWPM_FILTER_FLAG_PERSISTENT : FWPM_FILTER_FLAG_BOOTTIME;
            f.action.type = FWP_ACTION_BLOCK;
            f.weight.type = FWP_UINT8;
            f.weight.uint8 = 2;
            FWPM_FILTER_CONDITION0 conditions[2] = {0};
            conditions[0].fieldKey = FWPM_CONDITION_ALE_APP_ID;
            conditions[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
            conditions[0].conditionValue.byteBlob = app;
            conditions[1].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            FWP_BYTE_ARRAY16 loop6 = {{0}};
            loop6.byteArray16[15] = 1;
            if (v6) {
                conditions[1].conditionValue.type = FWP_BYTE_ARRAY16_TYPE;
                conditions[1].conditionValue.byteArray16 = &loop6;
            } else {
                conditions[1].conditionValue.type = FWP_UINT32;
                conditions[1].conditionValue.uint32 = i >= 4 ? 0x01010101u : 0x7f000001u;
            }
            f.numFilterConditions = ARRAYSIZE(conditions);
            f.filterCondition = conditions;
            err = FwpmFilterAdd0(engine, &f, NULL, NULL);
        }
        if (!err && remove) {
            err = FwpmSubLayerDeleteByKey0(engine, &PrSublayer);
            if (err == FWP_E_SUBLAYER_NOT_FOUND) err = 0;
        }
        err = End(engine, err);
    }
    if (engine) FwpmEngineClose0(engine);
    if (app) FwpmFreeMemory0((void **)&app);
    return err;
}

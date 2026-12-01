/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "metainfomgrone_fuzzer.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "capability_utils.h"
#include "constants.h"
#include "dh_context.h"
#include "dh_utils_tool.h"
#include "distributed_hardware_errno.h"
#include "distributed_hardware_log.h"
#include "meta_capability_info.h"
#include "meta_info_manager.h"

namespace OHOS {
namespace DistributedHardware {
namespace {
    const std::string VALID_UDID_HASH = "validUdidHash_123";
    const std::string VALID_DH_ID = "validDhId_123456";
    const std::string OTHER_VALID_UDID_HASH = "otherValidUdidHash";
    const std::string ONLINE_UDID = "onlineUdidTest123";
    const std::string ONLINE_UUID = "onlineUuidTest123";
    const std::string ONLINE_NETWORK_ID = "onlineNetworkId123";
    const std::string TEST_DEV_ID = "devId_test_123";
    const std::string TEST_DEV_NAME = "devName_test";
    const std::string TEST_DH_ATTRS = "attrs_test";
    const std::string TEST_DH_SUBTYPE = "subtype_test";
    const std::string TEST_UDID_HASH = "udidHash_test";
    const std::string TEST_NO_UUID_DEV_ID = "devId_no_uuid_test";
    const std::string TEST_ONLINE_DH_ID = "onlineDhId_test";
    const std::string TEST_ONLINE_EVENT_DH_ID = "dhId_online_test";
    const std::string TEST_VERSION = "1.0";
    constexpr uint16_t TEST_DEV_TYPE = 1;
    constexpr int32_t SLEEP_SECONDS = 3;
    std::once_flag g_initFlag;

    void InitMetaInfoManagerOnce()
    {
        std::call_once(g_initFlag, []() {
            MetaInfoManager::GetInstance()->Init();
        });
    }

    void SeedGlobalMetaInfoMap(uint16_t deviceType, DHType dhType, const std::string &deviceName,
        const std::string &dhAttrs, const std::string &dhSubtype, const std::string &dhId,
        std::shared_ptr<MetaCapabilityInfo> &otherMetaCapInfo)
    {
        // Seed the memory map to cover the found, not-found and nullptr pointer branches.
        auto mgr = MetaInfoManager::GetInstance();
        std::shared_ptr<MetaCapabilityInfo> metaCapInfo = std::make_shared<MetaCapabilityInfo>(VALID_DH_ID,
            TEST_DEV_ID, deviceName, deviceType, DHType::CAMERA, dhAttrs, dhSubtype, VALID_UDID_HASH,
            CompVersion { .sinkVersion = TEST_VERSION });
        mgr->globalMetaInfoMap_[metaCapInfo->GetKey()] = metaCapInfo;
        std::string onlineUdidHash = Sha256(ONLINE_UDID);
        std::shared_ptr<MetaCapabilityInfo> onlineMetaCapInfo = std::make_shared<MetaCapabilityInfo>(
            TEST_ONLINE_DH_ID, TEST_DEV_ID, deviceName, deviceType, dhType, dhAttrs, dhSubtype, onlineUdidHash,
            CompVersion { .sinkVersion = TEST_VERSION });
        mgr->globalMetaInfoMap_[onlineMetaCapInfo->GetKey()] = onlineMetaCapInfo;
        otherMetaCapInfo = std::make_shared<MetaCapabilityInfo>(dhId, TEST_DEV_ID, deviceName, deviceType,
            dhType, dhAttrs, dhSubtype, OTHER_VALID_UDID_HASH, CompVersion { .sinkVersion = TEST_VERSION });
        mgr->globalMetaInfoMap_[otherMetaCapInfo->GetKey()] = otherMetaCapInfo;
    }

    void CoverMetaInfoQueryBranches(const std::shared_ptr<MetaInfoManager> &mgr, DHType dhType,
        const std::string &peerUdid)
    {
        MetaCapInfoMap metaInfoMap;
        // Cover the dhType match and not match branches.
        mgr->GetMetaDataByDHType(dhType, metaInfoMap);
        mgr->GetMetaDataByDHType(DHType::CAMERA, metaInfoMap);

        std::vector<std::shared_ptr<MetaCapabilityInfo>> metaCapInfos;
        // Cover the udidHash match, not match and invalid branches.
        mgr->GetMetaCapInfosByUdidHash(VALID_UDID_HASH, metaCapInfos);
        mgr->GetMetaCapInfosByUdidHash(OTHER_VALID_UDID_HASH, metaCapInfos);
        mgr->GetMetaCapInfosByUdidHash(peerUdid, metaCapInfos);
    }

    void CoverMetaInfoRemoveBranches(const std::shared_ptr<MetaInfoManager> &mgr, const std::string &peerUdid,
        const std::string &dhId, const std::string &otherMetaKey)
    {
        // Cover the remove match and not match branches.
        mgr->RemoveMetaInfoInMemByUdid(ONLINE_UDID);
        mgr->RemoveMetaInfoInMemByUdid(peerUdid);

        // Cover the db adapter operation failed branch.
        mgr->ClearRemoteDeviceMetaInfoData(peerUdid, dhId);

        // Cover the found and not found branches.
        mgr->GetDhSubtypeByUdidHash(VALID_UDID_HASH, VALID_DH_ID);
        mgr->GetDhSubtypeByUdidHash(peerUdid, dhId);

        // Cover the nullptr pointer in map branch of GetDhSubtypeByUdidHash.
        mgr->globalMetaInfoMap_[otherMetaKey] = nullptr;
        mgr->GetDhSubtypeByUdidHash(OTHER_VALID_UDID_HASH, dhId);
    }

    void NotifyOnlineDeviceChangeOnce()
    {
        // Cover the uuid found branch with an online device, run only once to avoid repeated tasks.
        static std::once_flag onlineFlag;
        std::call_once(onlineFlag, []() {
            DHContext::GetInstance().AddOnlineDevice(ONLINE_UDID, ONLINE_UUID, ONLINE_NETWORK_ID);
            std::string deviceId = Sha256(ONLINE_UUID);
            std::shared_ptr<MetaCapabilityInfo> metaCapInfo = std::make_shared<MetaCapabilityInfo>(
                TEST_ONLINE_EVENT_DH_ID, deviceId, TEST_DEV_NAME, TEST_DEV_TYPE, DHType::CAMERA,
                TEST_DH_ATTRS, TEST_DH_SUBTYPE, TEST_UDID_HASH, CompVersion { .sinkVersion = TEST_VERSION });
            DistributedKv::Entry onlineEntry;
            onlineEntry.value = metaCapInfo->ToJsonString();
            std::vector<DistributedKv::Entry> inserts;
            inserts.push_back(onlineEntry);
            std::vector<DistributedKv::Entry> updates;
            std::vector<DistributedKv::Entry> deleteds;
            DistributedKv::ChangeNotification changeOnline(std::move(inserts), std::move(updates),
                std::move(deleteds), deviceId, true);
            MetaInfoManager::GetInstance()->OnChange(changeOnline);
            std::this_thread::sleep_for(std::chrono::seconds(SLEEP_SECONDS));
            DHContext::GetInstance().RemoveOnlineDeviceIdEntryByNetworkId(ONLINE_NETWORK_ID);
        });
    }

    void NotifyInvalidValueChange(const std::string &dhId, const std::string &invalidValue,
        const std::string &offlineDeviceId)
    {
        // Cover the json parse failed branch with fuzz value.
        DistributedKv::Entry insert;
        insert.key = dhId;
        insert.value = invalidValue;
        std::vector<DistributedKv::Entry> inserts;
        inserts.push_back(insert);
        std::vector<DistributedKv::Entry> updates;
        std::vector<DistributedKv::Entry> deleteds;
        DistributedKv::ChangeNotification changeIn(std::move(inserts), std::move(updates), std::move(deleteds),
            offlineDeviceId, true);
        MetaInfoManager::GetInstance()->OnChange(changeIn);
    }

    void NotifyValidValueChange(const std::string &dhId, const std::string &offlineDeviceId,
        uint16_t deviceType, DHType dhType, const std::string &deviceName, const std::string &dhAttrs,
        const std::string &dhSubtype)
    {
        // Cover the uuid empty branch with a valid json value.
        std::shared_ptr<MetaCapabilityInfo> metaCapInfo = std::make_shared<MetaCapabilityInfo>(dhId,
            TEST_NO_UUID_DEV_ID, deviceName, deviceType, dhType, dhAttrs, dhSubtype, VALID_UDID_HASH,
            CompVersion { .sinkVersion = TEST_VERSION });
        DistributedKv::Entry update;
        update.key = dhId;
        update.value = metaCapInfo->ToJsonString();
        std::vector<DistributedKv::Entry> validUpdates;
        validUpdates.push_back(update);
        DistributedKv::Entry delEntry;
        delEntry.key = dhId;
        delEntry.value = metaCapInfo->ToJsonString();
        std::vector<DistributedKv::Entry> validDeleteds;
        validDeleteds.push_back(delEntry);
        std::vector<DistributedKv::Entry> validInserts;
        DistributedKv::ChangeNotification changeValid(std::move(validInserts), std::move(validUpdates),
            std::move(validDeleteds), offlineDeviceId, true);
        MetaInfoManager::GetInstance()->OnChange(changeValid);
    }

    void NotifyCloudDataChange(const std::string &dhId)
    {
        // Cover the cloud data change branches.
        DistributedKv::DataOrigin origin;
        DistributedKv::KvStoreObserver::Keys keys;
        keys[DistributedKv::KvStoreObserver::ChangeOp::OP_INSERT].push_back(dhId);
        keys[DistributedKv::KvStoreObserver::ChangeOp::OP_UPDATE].push_back(dhId);
        keys[DistributedKv::KvStoreObserver::ChangeOp::OP_DELETE].push_back(dhId);
        MetaInfoManager::GetInstance()->OnChange(origin, std::move(keys));
    }
}

void MetaInfoManagerAddMetaCapInfosFuzzTest(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < sizeof(uint16_t) + sizeof(uint32_t))) {
        return;
    }

    InitMetaInfoManagerOnce();
    FuzzedDataProvider fdp(data, size);
    uint16_t deviceType = fdp.ConsumeIntegral<uint16_t>();
    DHType dhType = static_cast<DHType>(fdp.ConsumeIntegral<uint32_t>());
    std::string dhId = fdp.ConsumeRandomLengthString();
    std::string deviceId = fdp.ConsumeRandomLengthString();
    std::string deviceName = fdp.ConsumeRandomLengthString();
    std::string dhAttrs = fdp.ConsumeRandomLengthString();
    std::string dhSubtype = fdp.ConsumeRandomLengthString();
    std::string udidHash = fdp.ConsumeRandomLengthString();

    // Cover the empty infos branch.
    std::vector<std::shared_ptr<MetaCapabilityInfo>> emptyInfos;
    MetaInfoManager::GetInstance()->AddMetaCapInfos(emptyInfos);

    std::vector<std::shared_ptr<MetaCapabilityInfo>> metaCapInfos;
    std::shared_ptr<MetaCapabilityInfo> metaCapInfo = std::make_shared<MetaCapabilityInfo>(dhId, deviceId,
        deviceName, deviceType, dhType, dhAttrs, dhSubtype, udidHash, CompVersion { .sinkVersion = TEST_VERSION });
    metaCapInfos.push_back(metaCapInfo);
    // Cover the nullptr item branch.
    metaCapInfos.push_back(nullptr);
    // Cover the query failed and batch write failed branches.
    MetaInfoManager::GetInstance()->AddMetaCapInfos(metaCapInfos);
}

void MetaInfoManagerSyncFuzzTest(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    InitMetaInfoManagerOnce();
    FuzzedDataProvider fdp(data, size);
    std::string networkId = fdp.ConsumeRandomLengthString();
    std::string keyPrefix = fdp.ConsumeRandomLengthString();

    // Cover the id invalid branch.
    MetaInfoManager::GetInstance()->SyncDataByNetworkId(networkId);
    // Cover the db adapter operation branch.
    MetaInfoManager::GetInstance()->SyncDataByNetworkId(VALID_UDID_HASH);
    MetaInfoManager::GetInstance()->SyncRemoteMetaInfos();
    MetaCapInfoMap metaCapMap;
    // Cover the key prefix invalid and db query failed branches.
    MetaInfoManager::GetInstance()->GetDataByKeyPrefix(keyPrefix, metaCapMap);
    MetaInfoManager::GetInstance()->GetDataByKeyPrefix(VALID_UDID_HASH, metaCapMap);
}

void MetaInfoManagerMemMapFuzzTest(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < sizeof(uint16_t) + sizeof(uint32_t))) {
        return;
    }

    InitMetaInfoManagerOnce();
    FuzzedDataProvider fdp(data, size);
    uint16_t deviceType = fdp.ConsumeIntegral<uint16_t>();
    DHType dhType = static_cast<DHType>(fdp.ConsumeIntegral<uint32_t>());
    std::string dhId = fdp.ConsumeRandomLengthString();
    std::string deviceName = fdp.ConsumeRandomLengthString();
    std::string dhAttrs = fdp.ConsumeRandomLengthString();
    std::string dhSubtype = fdp.ConsumeRandomLengthString();
    std::string peerUdid = fdp.ConsumeRandomLengthString();

    std::shared_ptr<MetaCapabilityInfo> otherMetaCapInfo;
    SeedGlobalMetaInfoMap(deviceType, dhType, deviceName, dhAttrs, dhSubtype, dhId, otherMetaCapInfo);

    auto mgr = MetaInfoManager::GetInstance();
    CoverMetaInfoQueryBranches(mgr, dhType, peerUdid);
    CoverMetaInfoRemoveBranches(mgr, peerUdid, dhId, otherMetaCapInfo->GetKey());
    mgr->globalMetaInfoMap_.clear();
}

void MetaInfoManagerOnChangeFuzzTest(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < sizeof(uint16_t) + sizeof(uint32_t))) {
        return;
    }

    InitMetaInfoManagerOnce();
    FuzzedDataProvider fdp(data, size);
    uint16_t deviceType = fdp.ConsumeIntegral<uint16_t>();
    DHType dhType = static_cast<DHType>(fdp.ConsumeIntegral<uint32_t>());
    std::string dhId = fdp.ConsumeRandomLengthString();
    std::string deviceName = fdp.ConsumeRandomLengthString();
    std::string dhAttrs = fdp.ConsumeRandomLengthString();
    std::string dhSubtype = fdp.ConsumeRandomLengthString();
    std::string invalidValue = fdp.ConsumeRandomLengthString();
    std::string offlineDeviceId = Sha256(dhId);

    NotifyOnlineDeviceChangeOnce();
    NotifyInvalidValueChange(dhId, invalidValue, offlineDeviceId);
    NotifyValidValueChange(dhId, offlineDeviceId, deviceType, dhType, deviceName, dhAttrs, dhSubtype);
    NotifyCloudDataChange(dhId);
}

void MetaInfoManagerEventHandlerFuzzTest(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < sizeof(uint32_t))) {
        return;
    }

    InitMetaInfoManagerOnce();
    FuzzedDataProvider fdp(data, size);
    uint32_t eventId = fdp.ConsumeIntegral<uint32_t>();

    std::shared_ptr<AppExecFwk::EventRunner> runner = AppExecFwk::EventRunner::Create(true);
    std::shared_ptr<MetaInfoManager> nullMgr;
    MetaInfoManager::MetaInfoManagerEventHandler nullHandler(runner, nullMgr);
    // Cover the event null branch.
    AppExecFwk::InnerEvent::Pointer nullEvent = AppExecFwk::InnerEvent::Get(eventId);
    nullEvent.reset();
    nullHandler.ProcessEvent(nullEvent);
    // Cover the self ptr lock failed branch.
    nullHandler.ProcessEvent(AppExecFwk::InnerEvent::Get(eventId));

    MetaInfoManager::MetaInfoManagerEventHandler handler(runner, MetaInfoManager::GetInstance());
    // Cover the db recover event branch.
    handler.ProcessEvent(AppExecFwk::InnerEvent::Get(EVENT_META_INFO_DB_RECOVER));
    // Cover the undefined event branch.
    handler.ProcessEvent(AppExecFwk::InnerEvent::Get(eventId));
}
}
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    OHOS::DistributedHardware::MetaInfoManagerAddMetaCapInfosFuzzTest(data, size);
    OHOS::DistributedHardware::MetaInfoManagerSyncFuzzTest(data, size);
    OHOS::DistributedHardware::MetaInfoManagerMemMapFuzzTest(data, size);
    OHOS::DistributedHardware::MetaInfoManagerOnChangeFuzzTest(data, size);
    OHOS::DistributedHardware::MetaInfoManagerEventHandlerFuzzTest(data, size);
    return 0;
}

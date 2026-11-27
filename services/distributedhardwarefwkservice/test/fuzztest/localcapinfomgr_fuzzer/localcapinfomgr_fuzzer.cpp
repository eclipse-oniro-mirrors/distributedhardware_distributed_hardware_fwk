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

#include "localcapinfomgr_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "capability_info.h"
#include "constants.h"
#include "dh_utils_tool.h"
#include "distributed_hardware_errno.h"
#include "distributed_hardware_log.h"
#include "local_capability_info_manager.h"

namespace OHOS {
namespace DistributedHardware {
namespace {
    const std::string VALID_DEVICE_ID = "validDeviceId_123";
    const std::string VALID_DH_ID = "validDhId_123456";
    const std::string OTHER_VALID_DEVICE_ID = "otherValidDevId_";
    const std::string PEER_UUID = "peer_uuid_test_123";
    const std::string PEER_DH_ID = "peerDhId_test";

    void SeedGlobalCapInfoMap(uint16_t deviceType, DHType dhType, const std::string &deviceName,
        const std::string &dhAttrs, const std::string &dhSubtype, std::shared_ptr<CapabilityInfo> &capInfo)
    {
        auto mgr = LocalCapabilityInfoManager::GetInstance();
        std::string peerDeviceId = Sha256(PEER_UUID);
        capInfo = std::make_shared<CapabilityInfo>(VALID_DH_ID, VALID_DEVICE_ID, deviceName,
            deviceType, DHType::CAMERA, dhAttrs, dhSubtype);
        mgr->globalCapInfoMap_[capInfo->GetKey()] = capInfo;
        std::shared_ptr<CapabilityInfo> peerCapInfo = std::make_shared<CapabilityInfo>(PEER_DH_ID,
            peerDeviceId, deviceName, deviceType, dhType, dhAttrs, dhSubtype);
        mgr->globalCapInfoMap_[peerCapInfo->GetKey()] = peerCapInfo;
    }

    void CoverCapabilityQueryBranches(const std::shared_ptr<LocalCapabilityInfoManager> &mgr, DHType dhType,
        const std::string &deviceId, const std::string &dhId)
    {
        std::vector<std::shared_ptr<CapabilityInfo>> resInfos;
        mgr->GetCapabilitiesByDeviceId(VALID_DEVICE_ID, resInfos);
        mgr->GetCapabilitiesByDeviceId(OTHER_VALID_DEVICE_ID, resInfos);
        mgr->GetCapabilitiesByDeviceId(deviceId, resInfos);

        std::shared_ptr<CapabilityInfo> capPtr;
        mgr->GetCapability(VALID_DEVICE_ID, VALID_DH_ID, capPtr);
        mgr->GetCapability(OTHER_VALID_DEVICE_ID, VALID_DH_ID, capPtr);
        mgr->GetCapability(deviceId, dhId, capPtr);

        CapabilityInfoMap capabilityMap;
        mgr->GetDataByDHType(dhType, capabilityMap);
        mgr->GetDataByDHType(DHType::CAMERA, capabilityMap);
    }

    void CoverCapabilityRemoveBranches(const std::shared_ptr<LocalCapabilityInfoManager> &mgr,
        const std::string &deviceId, const std::string &dhId,
        const std::shared_ptr<CapabilityInfo> &capInfo)
    {
        // Cover the remove match and not match branches.
        mgr->RemoveLocalInfoInMemByUuid(PEER_UUID);
        mgr->RemoveLocalInfoInMemByUuid(deviceId);

        // Cover the found and not found branches of GetDhSubtype.
        mgr->GetDhSubtype(VALID_DEVICE_ID, VALID_DH_ID);
        mgr->GetDhSubtype(deviceId, dhId);

        // Cover the nullptr pointer in map branch of GetDhSubtype.
        mgr->globalCapInfoMap_[capInfo->GetKey()] = nullptr;
        mgr->GetDhSubtype(VALID_DEVICE_ID, VALID_DH_ID);
    }
}

void LocalCapabilityInfoManagerDBFuzzTest(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < sizeof(uint16_t) + sizeof(uint32_t))) {
        return;
    }

    FuzzedDataProvider fdp(data, size);
    uint16_t deviceType = fdp.ConsumeIntegral<uint16_t>();
    DHType dhType = static_cast<DHType>(fdp.ConsumeIntegral<uint32_t>());
    std::string dhId = fdp.ConsumeRandomLengthString();
    std::string deviceId = fdp.ConsumeRandomLengthString();
    std::string deviceName = fdp.ConsumeRandomLengthString();
    std::string dhAttrs = fdp.ConsumeRandomLengthString();
    std::string dhSubtype = fdp.ConsumeRandomLengthString();
    std::string keyPrefix = fdp.ConsumeRandomLengthString();
    std::string peerUuid = fdp.ConsumeRandomLengthString();

    std::shared_ptr<CapabilityInfo> capInfo = std::make_shared<CapabilityInfo>(dhId, deviceId, deviceName,
        deviceType, dhType, dhAttrs, dhSubtype);
    auto mgr = LocalCapabilityInfoManager::GetInstance();

    // dbAdapterPtr_ is nullptr when not inited, cover the nullptr and param check branches.
    mgr->SyncDeviceInfoFromDB(deviceId);
    mgr->UnInit();
    std::vector<std::shared_ptr<CapabilityInfo>> emptyInfos;
    mgr->AddCapability(emptyInfos);
    std::vector<std::shared_ptr<CapabilityInfo>> resInfos;
    resInfos.push_back(capInfo);
    resInfos.push_back(nullptr);
    mgr->AddCapability(resInfos);
    mgr->RemoveCapabilityInfoByKey(capInfo->GetKey());
    std::shared_ptr<CapabilityInfo> capPtr;
    mgr->GetDataByKey(capInfo->GetKey(), capPtr);
    CapabilityInfoMap capabilityMap;
    mgr->GetDataByKeyPrefix(keyPrefix, capabilityMap);
    mgr->ClearRemoteDeviceLocalInfoData(peerUuid);
}

void LocalCapabilityInfoManagerMemFuzzTest(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < sizeof(uint16_t) + sizeof(uint32_t))) {
        return;
    }

    FuzzedDataProvider fdp(data, size);
    uint16_t deviceType = fdp.ConsumeIntegral<uint16_t>();
    DHType dhType = static_cast<DHType>(fdp.ConsumeIntegral<uint32_t>());
    std::string dhId = fdp.ConsumeRandomLengthString();
    std::string deviceName = fdp.ConsumeRandomLengthString();
    std::string dhAttrs = fdp.ConsumeRandomLengthString();
    std::string dhSubtype = fdp.ConsumeRandomLengthString();
    std::string deviceId = fdp.ConsumeRandomLengthString();

    auto mgr = LocalCapabilityInfoManager::GetInstance();
    // Seed the memory map to cover the found, not-found and nullptr pointer branches.
    std::shared_ptr<CapabilityInfo> capInfo;
    SeedGlobalCapInfoMap(deviceType, dhType, deviceName, dhAttrs, dhSubtype, capInfo);
    CoverCapabilityQueryBranches(mgr, dhType, deviceId, dhId);
    CoverCapabilityRemoveBranches(mgr, deviceId, dhId, capInfo);
    mgr->globalCapInfoMap_.clear();
}
}
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    OHOS::DistributedHardware::LocalCapabilityInfoManagerDBFuzzTest(data, size);
    OHOS::DistributedHardware::LocalCapabilityInfoManagerMemFuzzTest(data, size);
    return 0;
}

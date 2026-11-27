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

#include "versioninfomgrone_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "constants.h"
#include "dh_context.h"
#include "dh_utils_tool.h"
#include "distributed_hardware_errno.h"
#include "distributed_hardware_log.h"
#include "impl_utils.h"
#include "version_info.h"
#include "version_info_manager.h"

namespace OHOS {
namespace DistributedHardware {
namespace {
    const std::string ONLINE_UDID = "onlineUdidTest123";
    const std::string ONLINE_UUID = "onlineUuidTest123";
    const std::string ONLINE_NETWORK_ID = "onlineNetworkId123";
    const std::string TEST_COMP_NAME = "comp_test";
    const std::string TEST_VERSION = "1.0";
    std::once_flag g_initFlag;

    void InitVersionInfoManagerOnce()
    {
        std::call_once(g_initFlag, []() {
            VersionInfoManager::GetInstance()->Init();
        });
    }

    CompVersion BuildCompVersion(const std::string &name, DHType dhType)
    {
        CompVersion compVer = { .name = name, .dhType = dhType, .handlerVersion = TEST_VERSION,
            .sourceVersion = TEST_VERSION, .sinkVersion = TEST_VERSION };
        return compVer;
    }
}

void VersionInfoManagerDBFuzzTest(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < sizeof(uint32_t))) {
        return;
    }

    InitVersionInfoManagerOnce();
    FuzzedDataProvider fdp(data, size);
    DHType dhType = static_cast<DHType>(fdp.ConsumeIntegral<uint32_t>());
    std::string deviceId = fdp.ConsumeRandomLengthString();
    std::string dhVersion = fdp.ConsumeRandomLengthString();
    std::string name = fdp.ConsumeRandomLengthString();

    VersionInfo versionInfo;
    versionInfo.deviceId = deviceId;
    versionInfo.dhVersion = dhVersion;
    CompVersion compVer = BuildCompVersion(name, dhType);
    compVer.haveFeature = true;
    compVer.sourceFeatureFilters.push_back(name);
    versionInfo.compVersions.insert(std::pair<DHType, CompVersion>(dhType, compVer));

    // Cover the db adapter not inited and operation failed branches.
    VersionInfoManager::GetInstance()->AddVersion(versionInfo);
    VersionInfo info;
    VersionInfoManager::GetInstance()->GetVersionInfoByDeviceId(deviceId, info);
    VersionInfoManager::GetInstance()->SyncVersionInfoFromDB(deviceId);
    VersionInfoManager::GetInstance()->RemoveVersionInfoByDeviceId(deviceId);
    VersionInfoManager::GetInstance()->SyncRemoteVersionInfos();

    // Cover the dbAdapterPtr_ nullptr branch after UnInit.
    VersionInfoManager::GetInstance()->UnInit();
    VersionInfoManager::GetInstance()->AddVersion(versionInfo);
    VersionInfoManager::GetInstance()->SyncRemoteVersionInfos();
    VersionInfoManager::GetInstance()->UnInit();
}

void VersionInfoManagerUpdateVersionCacheFuzzTest(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < sizeof(uint32_t))) {
        return;
    }

    InitVersionInfoManagerOnce();
    FuzzedDataProvider fdp(data, size);
    DHType dhType = static_cast<DHType>(fdp.ConsumeIntegral<uint32_t>());
    std::string deviceId = fdp.ConsumeRandomLengthString();
    std::string dhVersion = fdp.ConsumeRandomLengthString();

    VersionInfo versionInfo;
    versionInfo.deviceId = deviceId;
    versionInfo.dhVersion = dhVersion;
    versionInfo.compVersions.insert(std::pair<DHType, CompVersion>(dhType,
        BuildCompVersion(TEST_COMP_NAME, dhType)));
    // Cover the uuid not found branch.
    VersionInfoManager::GetInstance()->UpdateVersionCache(versionInfo);

    // Cover the uuid found branch with an online device.
    std::string onlineDeviceId = Sha256(ONLINE_UUID);
    versionInfo.deviceId = onlineDeviceId;
    DHContext::GetInstance().AddOnlineDevice(ONLINE_UDID, ONLINE_UUID, ONLINE_NETWORK_ID);
    VersionInfoManager::GetInstance()->UpdateVersionCache(versionInfo);
    DHContext::GetInstance().RemoveOnlineDeviceIdEntryByNetworkId(ONLINE_NETWORK_ID);
}

void VersionInfoManagerOnChangeFuzzTest(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < sizeof(uint32_t))) {
        return;
    }

    InitVersionInfoManagerOnce();
    FuzzedDataProvider fdp(data, size);
    DHType dhType = static_cast<DHType>(fdp.ConsumeIntegral<uint32_t>());
    std::string deviceId = fdp.ConsumeRandomLengthString();
    std::string dhVersion = fdp.ConsumeRandomLengthString();
    std::string invalidValue = fdp.ConsumeRandomLengthString();

    // Cover the json parse failed branches of the insert, update and delete records.
    DistributedKv::Entry invalidEntry;
    invalidEntry.key = deviceId;
    invalidEntry.value = invalidValue;
    std::vector<DistributedKv::Entry> invalidInserts;
    invalidInserts.push_back(invalidEntry);
    std::vector<DistributedKv::Entry> invalidUpdates;
    invalidUpdates.push_back(invalidEntry);
    std::vector<DistributedKv::Entry> invalidDeletes;
    invalidDeletes.push_back(invalidEntry);
    DistributedKv::ChangeNotification invalidChange(std::move(invalidInserts), std::move(invalidUpdates),
        std::move(invalidDeletes), deviceId, true);
    VersionInfoManager::GetInstance()->OnChange(invalidChange);

    // Cover the json valid branches with the uuid not found.
    VersionInfo versionInfo;
    versionInfo.deviceId = deviceId;
    versionInfo.dhVersion = dhVersion;
    versionInfo.compVersions.insert(std::pair<DHType, CompVersion>(dhType,
        BuildCompVersion(TEST_COMP_NAME, dhType)));
    std::string validValue = versionInfo.ToJsonString();
    DistributedKv::Entry validEntry;
    validEntry.key = deviceId;
    validEntry.value = validValue;
    std::vector<DistributedKv::Entry> validInserts;
    validInserts.push_back(validEntry);
    std::vector<DistributedKv::Entry> validUpdates;
    validUpdates.push_back(validEntry);
    std::vector<DistributedKv::Entry> validDeletes;
    validDeletes.push_back(validEntry);
    DistributedKv::ChangeNotification validChange(std::move(validInserts), std::move(validUpdates),
        std::move(validDeletes), deviceId, true);
    VersionInfoManager::GetInstance()->OnChange(validChange);
}

void VersionInfoManagerEventHandlerFuzzTest(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < sizeof(uint32_t))) {
        return;
    }

    InitVersionInfoManagerOnce();
    FuzzedDataProvider fdp(data, size);
    uint32_t eventId = fdp.ConsumeIntegral<uint32_t>();

    std::shared_ptr<AppExecFwk::EventRunner> runner = AppExecFwk::EventRunner::Create(true);
    std::shared_ptr<VersionInfoManager> nullMgr;
    VersionInfoManager::VersionInfoManagerEventHandler nullHandler(runner, nullMgr);
    // Cover the event null branch.
    AppExecFwk::InnerEvent::Pointer nullEvent = AppExecFwk::InnerEvent::Get(eventId);
    nullEvent.reset();
    nullHandler.ProcessEvent(nullEvent);
    // Cover the self ptr lock failed branch.
    nullHandler.ProcessEvent(AppExecFwk::InnerEvent::Get(eventId));

    VersionInfoManager::VersionInfoManagerEventHandler handler(runner, VersionInfoManager::GetInstance());
    // Cover the db recover event branch.
    handler.ProcessEvent(AppExecFwk::InnerEvent::Get(EVENT_VERSION_INFO_DB_RECOVER));
    // Cover the undefined event branch.
    handler.ProcessEvent(AppExecFwk::InnerEvent::Get(eventId));
}
}
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    OHOS::DistributedHardware::VersionInfoManagerDBFuzzTest(data, size);
    OHOS::DistributedHardware::VersionInfoManagerUpdateVersionCacheFuzzTest(data, size);
    OHOS::DistributedHardware::VersionInfoManagerOnChangeFuzzTest(data, size);
    OHOS::DistributedHardware::VersionInfoManagerEventHandlerFuzzTest(data, size);
    return 0;
}

/*
 * Copyright (c) 2022-2025 Huawei Device Co., Ltd.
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

#include "componentmanager_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <fuzzer/FuzzedDataProvider.h>

#include "component_disable.h"
#include "component_enable.h"
#include "component_manager.h"
#include "constants.h"
#include "distributed_hardware_errno.h"
#include "distributed_hardware_log.h"
#include "dh_data_sync_trigger_listener.h"
#include "dh_state_listener.h"
#include "event_handler.h"

namespace OHOS {
namespace DistributedHardware {
/* Process-wide one-shot initialization: runs once per fuzz session instead of an
 * Init/UnInit pair per input, so a single input no longer pays thread create/join
 * cycles. The call sequence also covers two robustness paths: the duplicate Init
 * relies on the ReleaseRunner guard at the DHCommTool::Init entry (without that
 * guard, re-assigning a joinable std::thread terminates the process), and the
 * UnInit-then-rebuild mirrors a quick offline-then-online device cycle.
 * The manager is left in the initialized state for the APIs under test. */
void EnsureComponentManagerInit()
{
    static bool inited = []() {
        ComponentManager::GetInstance().Init();
        ComponentManager::GetInstance().Init();
        ComponentManager::GetInstance().UnInit();
        ComponentManager::GetInstance().Init();
        return true;
    }();
    (void)inited;
}

void ComponentManagerFuzzTest(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < sizeof(int32_t) + sizeof(int32_t) + sizeof(uint32_t))) {
        return;
    }

    FuzzedDataProvider fdp(data, size);
    int32_t callingUid = fdp.ConsumeIntegral<int32_t>();
    int32_t callingPid = fdp.ConsumeIntegral<int32_t>();
    DHType dhType = static_cast<DHType>(fdp.ConsumeIntegral<uint32_t>());
    std::string networkId = fdp.ConsumeRandomLengthString();
    std::string uuid = fdp.ConsumeRandomLengthString();
    std::string dhId = fdp.ConsumeRandomLengthString();
    std::string udId = fdp.ConsumeRandomLengthString();
    bool enableSource = false;
    sptr<IHDSinkStatusListener> sinkListener = nullptr;
    sptr<IHDSourceStatusListener> sourceListener = nullptr;
    DHDescriptor dhDescriptor {
        .id = dhId,
        .dhType = dhType
    };

    ComponentManager::GetInstance().Enable(networkId, uuid, dhId, dhType);
    ComponentManager::GetInstance().Disable(networkId, uuid, dhId, dhType);
    ComponentManager::GetInstance().CheckDemandStart(udId, uuid, dhType, enableSource);
    ComponentManager::GetInstance().RegisterDHStatusListener(sinkListener, callingUid, callingPid);
    ComponentManager::GetInstance().UnregisterDHStatusListener(sinkListener, callingUid, callingPid);
    ComponentManager::GetInstance().RegisterDHStatusListener(networkId, sourceListener, callingUid, callingPid);
    ComponentManager::GetInstance().UnregisterDHStatusListener(networkId, sourceListener, callingUid, callingPid);
    ComponentManager::GetInstance().EnableSink(dhDescriptor, callingUid, callingPid);
    ComponentManager::GetInstance().DisableSink(dhDescriptor, callingUid, callingPid);
    ComponentManager::GetInstance().EnableSource(networkId, dhDescriptor, callingUid, callingPid);
    ComponentManager::GetInstance().DisableSource(networkId, dhDescriptor, callingUid, callingPid);
    ComponentManager::GetInstance().ForceDisableSink(dhDescriptor);
    ComponentManager::GetInstance().ForceDisableSource(networkId, dhDescriptor);
}

void OnDataSyncTriggerFuzzTest(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider fdp(data, size);
    std::string networkId = fdp.ConsumeRandomLengthString();
    DHDataSyncTriggerListener dhDataSyncTrigger;
    dhDataSyncTrigger.OnDataSyncTrigger(networkId);
}

void OnStateChangedFuzzTest(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider fdp(data, size);
    std::string networkId = fdp.ConsumeRandomLengthString();
    std::string dhId = fdp.ConsumeRandomLengthString();
    BusinessState state = BusinessState::UNKNOWN;
    DHStateListener dhData;
    dhData.OnStateChanged(networkId, dhId, state);
}
}
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    OHOS::DistributedHardware::EnsureComponentManagerInit();
    OHOS::DistributedHardware::ComponentManagerFuzzTest(data, size);
    OHOS::DistributedHardware::OnDataSyncTriggerFuzzTest(data, size);
    OHOS::DistributedHardware::OnStateChangedFuzzTest(data, size);
    return 0;
}


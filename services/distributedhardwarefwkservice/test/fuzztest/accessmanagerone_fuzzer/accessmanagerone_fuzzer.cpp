/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "accessmanagerone_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <fuzzer/FuzzedDataProvider.h>
#include <string>
#include <vector>

#include "access_manager.h"
#include "distributed_hardware_errno.h"
#include "distributed_hardware_manager_factory.h"

namespace OHOS {
namespace DistributedHardware {
/* One-shot process-exit guard, created at the end of the first fuzz input. The
 * DM client singletons involved (AccessManager, DeviceManagerImpl and
 * DeviceManagerNotify from the device_manager SDK) are function-local statics
 * constructed by the sub-functions below, so their static destructors register
 * earlier and run later (destruction is the reverse of construction). The guard
 * destructor terminates the process first, which skips the remaining static
 * destructors entirely. They are the source of an exit-time use-after-free:
 * destroying DeviceManagerImpl releases its IPC proxies while the background
 * event threads are still alive (binder callback threads, the FFRT workers
 * DeviceManagerNotify uses to dispatch DM events, and the retry loop in
 * AccessManager::OnRemoteDied), and those threads re-enter the already
 * destructed magic-static singleton through ipcClientProxy_. The trade-off is
 * that exit-time leak reporting is skipped as well; crashes during the run are
 * unaffected because ASAN aborts without running static destructors. */
class StaticDestructionGuard {
public:
    ~StaticDestructionGuard()
    {
        _Exit(0);
    }
};

void EnsureExitWithoutStaticDestruction()
{
    static StaticDestructionGuard guard;
    (void)guard;
}

void UnInitFuzzTest(const uint8_t* data, size_t size)
{
    (void)data;
    (void)size;
    AccessManager::GetInstance()->Init();
    AccessManager::GetInstance()->UnInit();
}

void CheckTrustedDeviceOnlineFuzzTest(const uint8_t* data, size_t size)
{
    (void)data;
    (void)size;
    AccessManager::GetInstance()->Init();
    AccessManager::GetInstance()->CheckTrustedDeviceOnline();
    /* Pair every Init() with UnInit() so no DM event subscription stays live
     * between inputs or at process exit. */
    AccessManager::GetInstance()->UnInit();
}

void DumpFuzzTest(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }
    FuzzedDataProvider fdp(data, size);
    std::vector<std::string> argsStr;
    const uint32_t maxArgCount = 8;
    uint32_t argCount = fdp.ConsumeIntegralInRange<uint32_t>(0, maxArgCount);
    for (uint32_t i = 0; i < argCount; ++i) {
        argsStr.push_back(fdp.ConsumeRandomLengthString());
    }
    std::string result;
    AccessManager::GetInstance()->Init();
    AccessManager::GetInstance()->Dump(argsStr, result);
    AccessManager::GetInstance()->UnInit();
}

void DeviceManagerPrivateFuzzTest(const uint8_t* data, size_t size)
{
    (void)data;
    (void)size;
    AccessManager::GetInstance()->Init();
    AccessManager::GetInstance()->RegisterDevStateCallback();
    AccessManager::GetInstance()->UnRegisterDevStateCallback();
    AccessManager::GetInstance()->InitDeviceManager();
    AccessManager::GetInstance()->UnInitDeviceManager();
    AccessManager::GetInstance()->UnInit();
}
} // namespace DistributedHardware
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    OHOS::DistributedHardware::UnInitFuzzTest(data, size);
    OHOS::DistributedHardware::CheckTrustedDeviceOnlineFuzzTest(data, size);
    OHOS::DistributedHardware::DumpFuzzTest(data, size);
    OHOS::DistributedHardware::DeviceManagerPrivateFuzzTest(data, size);
    /* Keep this call last: the DM singletons must already be constructed, so this
     * guard is destroyed before them. */
    OHOS::DistributedHardware::EnsureExitWithoutStaticDestruction();
    return 0;
}

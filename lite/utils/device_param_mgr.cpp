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

/*
 * lite variant of utils/src/device_param_mgr.cpp.
 * lite has no os_account and no enterprise space: QueryUserBelongToSpace
 * and QueryDeviceSpaceMode always return false, so GetDeviceSyncDataMode
 * degenerates to the E2E sync switch (isDeviceE2ESync_).
 */

#include "device_param_mgr.h"

#include <cstring>

#include <parameter.h>

#include "distributed_hardware_log.h"

namespace OHOS {
namespace DistributedHardware {
namespace {
    constexpr int32_t BUF_LENTH = 128;
    const char *SYNC_TYPE_E2E = "1";
    const char *DATA_SYNC_PARAM = "persist.distributed_scene.sys_settings_data_sync";
}
FWK_IMPLEMENT_SINGLE_INSTANCE(DeviceParamMgr);
bool DeviceParamMgr::QueryUserBelongToSpace()
{
    DHLOGI("User is not an enterprise user.");
    return false;
}

bool DeviceParamMgr::QueryDeviceSpaceMode()
{
    DHLOGI("Enterprise space close");
    return false;
}

bool DeviceParamMgr::GetDeviceSyncDataMode()
{
    if (!isDeviceE2ESync_.load()) {
        return false;
    }
    if (QueryDeviceSpaceMode() && !QueryUserBelongToSpace()) {
        return false;
    }
    return true;
}
}
}

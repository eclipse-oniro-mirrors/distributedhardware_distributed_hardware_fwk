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

#include "hdf_operate.h"

#include <dlfcn.h>

#include "component_loader.h"
#include "distributed_hardware_errno.h"
#include "distributed_hardware_log.h"
#include "task_board.h"
#include "task_executor.h"
#include "task_factory.h"

#undef DH_LOG_TAG
#define DH_LOG_TAG "HdfOperator"

namespace OHOS {
namespace DistributedHardware {
int32_t HdfOperator::UnLoadDistributedHDF()
{
    DHLOGI("UnLoad hdf impl begin, dhType = %{public}#X!", dhType_);
    std::unique_lock<std::mutex> loadRefLocker(hdfLoadRefMutex_);
    if (hdfLoadRef_ <= 0) {
        DHLOGI("The hdf impl has been unloaded, dhType = %{public}#X!", dhType_);
        return DH_FWK_SUCCESS;
    }
    if (hdfLoadRef_ > 1) {
        hdfLoadRef_--;
        DHLOGI("The hdf impl has been loaded, just dec ref, dhType = %{public}#X!", dhType_);
        return DH_FWK_SUCCESS;
    }
    auto ret = sourcePtr_->UnLoadDistributedHDF();
    if (ret != DH_FWK_SUCCESS) {
        DHLOGE("Source handler unload hdf failed, dhType = %{public}#X, ret = %{public}d.", dhType_, ret);
        return ret;
    }
    hdfLoadRef_--;
    DHLOGI("UnLoad hdf impl end, dhType = %{public}#X!", dhType_);
    return DH_FWK_SUCCESS;
}

void HdfOperator::ResetRefCount()
{
    DHLOGI("Reset reference count, dhType = %{public}#X!", dhType_);
    std::unique_lock<std::mutex> loadRefLocker(hdfLoadRefMutex_);
    hdfLoadRef_ = 0;
}

FWK_IMPLEMENT_SINGLE_INSTANCE(HdfOperateManager);


void HdfOperateManager::ResetRefCount(DHType dhType)
{
    DHLOGI("Reset ref count begin, dhType = %{public}#X!", dhType);
    std::unique_lock<std::mutex> hdfOperateMapLocker(hdfOperateMapMutex_);
    auto itHdfOperate = hdfOperateMap_.find(dhType);
    if (itHdfOperate == hdfOperateMap_.end()) {
        DHLOGI("The hdf operate has not been created yet, dhType = %{public}#X!", dhType);
        return;
    }
    auto hdfOperate = itHdfOperate->second;
    hdfOperate->ResetRefCount();
    DHLOGI("reset ref count end, dhType = %{public}#X!", dhType);
}

bool HdfOperateManager::IsAnyHdfInuse()
{
    return hdfInuseRefCount_.load(std::memory_order_acquire) > 0;
}


void HdfDeathCallbackImpl::OnHdfHostDied()
{
    DHLOGI("On hdf died, dhType = %{public}#X!", dhType_);
    HdfOperateManager::GetInstance().ResetRefCount(dhType_);
}
} // namespace DistributedHardware
} // namespace OHOS

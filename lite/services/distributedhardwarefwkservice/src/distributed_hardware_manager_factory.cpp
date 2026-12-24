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

#include "distributed_hardware_manager_factory.h"

#include <cstdlib>
#include <dlfcn.h>
#include <pthread.h>
#include <string>
#include <thread>
#include <vector>

#include "dm_device_info.h"
#include "device_manager.h"

#include "anonymous_string.h"
#include "constants.h"
#include "component_manager.h"
#include "dh_context.h"
#include "dh_utils_tool.h"
#include "distributed_hardware_errno.h"
#include "distributed_hardware_log.h"
#include "distributed_hardware_manager.h"
#include "task_board.h"
#include "task_executor.h"
#include "task_factory.h"

namespace OHOS {
namespace DistributedHardware {
namespace {
    constexpr int32_t OLD_HO_DEVICE_TYPE = -1;
    constexpr int32_t NEW_HO_DEVICE_TYPE = 11;
    const std::string SA_STATUS_TASK_ID = "sa_status_task";
    constexpr int32_t DELAY_TIME_MS = 480000;
}
#undef DH_LOG_TAG
#define DH_LOG_TAG "DistributedHardwareManagerFactory"

namespace {
// lite (DM pure-C vtable SDK, baseline drift @fae6ed46): the native_cpp C++
// DeviceManager SDK is an empty group on lite, so trusted-device queries are
// adapted to DmDeviceManagerGetInstance()'s vtable. Only the fields the lite
// IPC actually transports are kept (deviceId/deviceName/deviceTypeId/
// networkId/authForm; extraData is not transported over IPC -> "").
struct DmDeviceInfoLite {
    std::string networkId;
    std::string extraData;
    uint16_t deviceTypeId = 0;
};

int32_t GetTrustedDeviceListLite(std::vector<DmDeviceInfoLite> &deviceList)
{
    DeviceManager *dm = DmDeviceManagerGetInstance();
    if (dm == nullptr || dm->vtable == nullptr || dm->vtable->GetTrustedDeviceList == nullptr) {
        DHLOGE("DM lite instance or GetTrustedDeviceList is unavailable");
        return ERR_DH_FWK_HARDWARE_MANAGER_INIT_FAILED;
    }
    DmString pkgName = DmStringCreate(DH_FWK_PKG_NAME);
    DmString extra = DmStringCreateEmpty();
    DmVec_DmDeviceInfo dmList;
    (void)DmVec_DmDeviceInfo_Init(&dmList);
    int32_t ret = dm->vtable->GetTrustedDeviceList(&pkgName, &extra, &dmList);
    if (ret == DH_FWK_SUCCESS) {
        int32_t count = DmVec_DmDeviceInfo_Size(&dmList);
        for (int32_t i = 0; i < count; i++) {
            const DmDeviceInfo *info = DmVec_DmDeviceInfo_At(&dmList, i);
            if (info == nullptr) {
                continue;
            }
            DmDeviceInfoLite item;
            item.networkId = std::string(info->networkId, strnlen(info->networkId, DM_MAX_DEVICE_ID_LEN));
            item.deviceTypeId = info->deviceTypeId;
            const char *extraCstr = DmStringCstr(&info->extraData);
            item.extraData = (extraCstr != nullptr) ? std::string(extraCstr) : std::string();
            deviceList.push_back(item);
        }
    }
    DmVec_DmDeviceInfo_Destroy(&dmList);
    DmStringDestroy(&pkgName);
    DmStringDestroy(&extra);
    return ret;
}
} // namespace

FWK_IMPLEMENT_SINGLE_INSTANCE(DistributedHardwareManagerFactory);
bool DistributedHardwareManagerFactory::InitLocalDevInfo()
{
    DHLOGI("InitLocalDevInfo start");
    auto initResult = DistributedHardwareManager::GetInstance().LocalInit();
    if (initResult != DH_FWK_SUCCESS) {
        DHLOGE("LocalInit failed, errCode = %{public}d", initResult);
        return false;
    }
    // lite: no IsDeviceOnline() on the C vtable; trusted-online list is the
    // closest equivalent (DM lite returns trusted AND online devices).
    std::vector<DmDeviceInfoLite> trustedList;
    GetTrustedDeviceListLite(trustedList);
    if (!trustedList.empty()) {
        DHLOGI("There is other device online, on need just init db, use normal logic");
        return true;
    }
    DHLOGI("init local dev info, create exit dfwk task!");
    TaskParam taskParam;
    auto task = TaskFactory::GetInstance().CreateTask(TaskType::EXIT_DFWK, taskParam, nullptr);
    TaskExecutor::GetInstance().PushTask(task);
    return true;
}

bool DistributedHardwareManagerFactory::Init()
{
    DHLOGI("start");
    auto initResult = DistributedHardwareManager::GetInstance().Initialize();
    if (initResult != DH_FWK_SUCCESS) {
        DHLOGE("Initialize failed, errCode = %{public}d", initResult);
        return false;
    }
    isInit_.store(true);
    releaseStatus_.store(false);
    DHLOGI("success");
    return true;
}

void DistributedHardwareManagerFactory::UnInit()
{
    DHLOGI("start");
    std::lock_guard<std::mutex> lock(releaseProcessMutex_);
    if (releaseStatus_.load()) {
        DHLOGE("Releasing resources is complete, not need to be released again.");
        return;
    }
    releaseStatus_.store(true);

    // release all the resources synchronously
    DistributedHardwareManager::GetInstance().Release();
    isInit_.store(false);
    flagUnInit_.store(false);
    CheckExitSAOrNot();
}

void DistributedHardwareManagerFactory::DelaySaStatusTask()
{
}

void DistributedHardwareManagerFactory::ExitDHFWK()
{
    DHLOGI("No device online or deviceList is over size, exit sa process");
}

void DistributedHardwareManagerFactory::CheckExitSAOrNot()
{
    // lite (DM pure-C vtable SDK): no IsDeviceOnline(); keep the pre-drift
    // trusted-device-list based check, adapted via GetTrustedDeviceListLite().
    // HdfOperateManager is not part of the lite surface (hdf_operate lite has
    // no SA monitoring), so the IsAnyHdfInuse() condition is dropped here.
    std::vector<DmDeviceInfoLite> deviceList;
    GetTrustedDeviceListLite(deviceList);
    if ((deviceList.empty() || deviceList.size() > MAX_ONLINE_DEVICE_SIZE) &&
        DHContext::GetInstance().GetIsomerismConnectCount() == 0) {
        ExitDHFWK();
        return;
    }

    DHLOGI("After uninit, DM report devices online, reinit");
    Init();
    deviceList.clear();
    GetTrustedDeviceListLite(deviceList);
    if (deviceList.size() > MAX_ONLINE_DEVICE_SIZE) {
        DHLOGE("DeviceList size is invalid!");
        return;
    }
    for (const auto &deviceInfo : deviceList) {
        const auto networkId = deviceInfo.networkId;
        const auto uuid = GetUUIDByDm(networkId);
        const auto udid = GetUDIDByDm(networkId);
        DHLOGI("Send trusted device online, networkId = %{public}s, uuid = %{public}s",
            GetAnonyString(networkId).c_str(), GetAnonyString(uuid).c_str());
        uint16_t deviceType = deviceInfo.deviceTypeId;
        int32_t osType = GetDeviceSystemType(deviceInfo.extraData);
        std::thread([this, networkId, uuid, udid, deviceType, osType]() {
            this->SendOnLineEvent(networkId, uuid, udid, deviceType, osType);
        }).detach();
    }
}

int32_t DistributedHardwareManagerFactory::SendOnLineEvent(const std::string &networkId, const std::string &uuid,
    const std::string &udid, uint16_t deviceType, int32_t osType)
{
    if (!IsIdLengthValid(networkId) || !IsIdLengthValid(uuid) || !IsIdLengthValid(udid)) {
        return ERR_DH_FWK_PARA_INVALID;
    }
    int32_t ret = pthread_setname_np(pthread_self(), SEND_ONLINE);
    if (ret != DH_FWK_SUCCESS) {
        DHLOGE("SendOnLineEvent setname failed.");
    }

    if (flagUnInit_.load()) {
        /* lite daemon stays alive after all devices go offline; an incoming
         * online event ends the all-offline window. The flag's only clear
         * site is the end of Factory::UnInit's full path, which is skipped
         * when UnInit early-returns on releaseStatus_ — a stale flag would
         * reject every online event (-10502) forever. */
        DHLOGW("clear stale uninit flag on incoming online event, networkId: %{public}s",
            GetAnonyString(networkId).c_str());
        flagUnInit_.store(false);
    }

    if (DHContext::GetInstance().IsDeviceOnline(uuid)) {
        DHLOGW("device is already online, uuid = %{public}s", GetAnonyString(uuid).c_str());
        return ERR_DH_FWK_HARDWARE_MANAGER_DEVICE_REPEAT_ONLINE;
    }

    DHContext::GetInstance().AddOnlineDevice(udid, uuid, networkId);
    DHContext::GetInstance().AddRealTimeOnlineDeviceNetworkId(networkId);
    DHContext::GetInstance().AddOnlineDeviceType(networkId, deviceType);
    DHContext::GetInstance().AddOnlineDeviceOSType(networkId, osType);

    if (!isInit_.load() && !Init()) {
        DHLOGE("distributedHardwareMgr is null");
        return ERR_DH_FWK_HARDWARE_MANAGER_INIT_FAILED;
    }

    if (osType == OLD_HO_DEVICE_TYPE || osType == NEW_HO_DEVICE_TYPE) {
        DHLOGE("double frame device, networkId = %{public}s, uuid = %{public}s, udid = %{public}s, need clear data.",
            GetAnonyString(networkId).c_str(), GetAnonyString(uuid).c_str(), GetAnonyString(udid).c_str());
    }
    auto onlineResult = DistributedHardwareManager::GetInstance().SendOnLineEvent(networkId, uuid, udid, deviceType);
    if (onlineResult != DH_FWK_SUCCESS) {
        DHLOGE("online failed, errCode = %{public}d", onlineResult);
        return onlineResult;
    }
    return DH_FWK_SUCCESS;
}

int32_t DistributedHardwareManagerFactory::SendOffLineEvent(const std::string &networkId, const std::string &uuid,
    const std::string &udid, uint16_t deviceType)
{
    if (!IsIdLengthValid(networkId) || !IsIdLengthValid(uuid) || !IsIdLengthValid(udid)) {
        return ERR_DH_FWK_PARA_INVALID;
    }
    if (!isInit_.load() && !Init()) {
        DHLOGE("distributedHardwareMgr is null");
        return ERR_DH_FWK_HARDWARE_MANAGER_INIT_FAILED;
    }

    if (!DHContext::GetInstance().IsDeviceOnline(uuid)) {
        DHLOGE("Device not online, networkId: %{public}s, uuid: %{public}s",
            GetAnonyString(networkId).c_str(), GetAnonyString(uuid).c_str());
        return ERR_DH_FWK_HARDWARE_MANAGER_DEVICE_REPEAT_OFFLINE;
    }

    /* Atomic idempotency: remove the uuid-level online mark synchronously here.
     * The original implementation removed it only inside the async OffLineTask
     * (offline_task.cpp), leaving check-vs-delete separated by the whole task
     * queue — while OffLineTask is stuck in its disable state machine every
     * duplicate offline event passes the dedup check and creates another
     * OffLineTask. This entry path is serialized against OnDeviceOnline by
     * AccessManager::accessMutex_, so check+delete share one synchronous
     * critical section. The async removal in OffLineTask stays as a
     * (idempotent) safety net. */
    DHContext::GetInstance().RemoveOnlineDeviceIdEntryByNetworkId(networkId);

    DHContext::GetInstance().DeleteRealTimeOnlineDeviceNetworkId(networkId);
    if (DHContext::GetInstance().GetRealTimeOnlineDeviceCount() == 0 &&
        DHContext::GetInstance().GetIsomerismConnectCount() == 0) {
        flagUnInit_.store(true);
        DHLOGI("no online device, set uninit flag true");
    }

    auto offlineResult = DistributedHardwareManager::GetInstance().SendOffLineEvent(networkId, uuid, udid, deviceType);
    if (offlineResult != DH_FWK_SUCCESS) {
        DHLOGE("offline failed, errCode = %{public}d", offlineResult);
    }
    return DH_FWK_SUCCESS;
}

int32_t DistributedHardwareManagerFactory::Dump(const std::vector<std::string> &argsStr, std::string &result)
{
    return DistributedHardwareManager::GetInstance().Dump(argsStr, result);
}

void DistributedHardwareManagerFactory::ActiveSyncDataByNetworkId(const std::string &networkId)
{
    DHLOGI("active sync data, networkId: %{public}s", GetAnonyString(networkId).c_str());
}

} // namespace DistributedHardware
} // namespace OHOS

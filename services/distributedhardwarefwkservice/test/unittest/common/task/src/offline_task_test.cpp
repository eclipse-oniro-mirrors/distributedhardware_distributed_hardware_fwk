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

#include "offline_task.h"
#include <gtest/gtest.h>
#include <thread>
#include <chrono>

#include "dh_context.h"

using namespace testing::ext;
using namespace OHOS::DistributedHardware;

class OffLineTaskTest : public testing::Test {
protected:
    void SetUp() override {}
    void TearDown() override {}
};

HWTEST_F(OffLineTaskTest, test_ctor_sets_task_type, TestSize.Level1)
{
    auto task = std::make_shared<OffLineTask>("network_id", "uuid", "udid", "dh_id", DHType::CAMERA);
    EXPECT_EQ(task->GetTaskType(), TaskType::OFF_LINE);
}

HWTEST_F(OffLineTaskTest, test_ctor_sets_task_steps, TestSize.Level1)
{
    auto task = std::make_shared<OffLineTask>("network_id", "uuid", "udid", "dh_id", DHType::CAMERA);
    auto steps = task->GetTaskSteps();
    EXPECT_EQ(steps.size(), 5);
}

HWTEST_F(OffLineTaskTest, test_do_task_basic, TestSize.Level1)
{
    auto task = std::make_shared<OffLineTask>("network_id", "uuid", "udid", "dh_id", DHType::CAMERA);
    EXPECT_NO_FATAL_FAILURE(task->DoTask());
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
}

HWTEST_F(OffLineTaskTest, test_notify_father_finish, TestSize.Level1)
{
    auto task = std::make_shared<OffLineTask>("network_id", "uuid", "udid", "dh_id", DHType::CAMERA);
    EXPECT_NO_FATAL_FAILURE(task->NotifyFatherFinish("test_task_id"));
}

HWTEST_F(OffLineTaskTest, test_wait_disable_finish_keeps_entry_when_reonline, TestSize.Level1)
{
    // A re-online event restored the real-time record while the offline task was running:
    // the uuid entry must be kept so uuid/networkId queries never see a gap.
    const std::string networkId = "111111";
    const std::string uuid = "222222";
    const std::string udid = "333333";
    DHContext::GetInstance().AddOnlineDevice(udid, uuid, networkId);
    DHContext::GetInstance().AddRealTimeOnlineDeviceNetworkId(networkId);
    auto task = std::make_shared<OffLineTask>(networkId, uuid, udid, "dh_id", DHType::CAMERA);
    EXPECT_NO_FATAL_FAILURE(task->WaitDisableTaskFinish());
    EXPECT_EQ(DHContext::GetInstance().IsDeviceOnline(uuid), true);
    DHContext::GetInstance().RemoveOnlineDeviceIdEntryByNetworkId(networkId);
    DHContext::GetInstance().DeleteRealTimeOnlineDeviceNetworkId(networkId);
}

HWTEST_F(OffLineTaskTest, test_wait_disable_finish_removes_entry_when_offline, TestSize.Level1)
{
    // Genuine offline (no re-online, real-time record absent): the uuid entry is removed as
    // before.
    const std::string networkId = "444444";
    const std::string uuid = "555555";
    const std::string udid = "666666";
    DHContext::GetInstance().AddOnlineDevice(udid, uuid, networkId);
    DHContext::GetInstance().DeleteRealTimeOnlineDeviceNetworkId(networkId);
    auto task = std::make_shared<OffLineTask>(networkId, uuid, udid, "dh_id", DHType::CAMERA);
    EXPECT_NO_FATAL_FAILURE(task->WaitDisableTaskFinish());
    EXPECT_EQ(DHContext::GetInstance().IsDeviceOnline(uuid), false);
    DHContext::GetInstance().RemoveOnlineDeviceIdEntryByNetworkId(networkId);
}

HWTEST_F(OffLineTaskTest, test_do_task_keeps_entry_when_reonline, TestSize.Level1)
{
    // Full async task flow: with the real-time record restored by a re-online event, the uuid
    // entry survives the whole OffLineTask execution (guard) — including the tail look-back
    // (empty trusted list in unittest) and the all-devices-offline check.
    const std::string networkId = "777777";
    const std::string uuid = "888888";
    const std::string udid = "999999";
    DHContext::GetInstance().AddOnlineDevice(udid, uuid, networkId);
    DHContext::GetInstance().AddRealTimeOnlineDeviceNetworkId(networkId);
    auto task = std::make_shared<OffLineTask>(networkId, uuid, udid, "dh_id", DHType::CAMERA);
    EXPECT_NO_FATAL_FAILURE(task->DoTask());
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    EXPECT_EQ(DHContext::GetInstance().IsDeviceOnline(uuid), true);
    EXPECT_EQ(DHContext::GetInstance().IsRealTimeOnlineDevice(networkId), true);
    DHContext::GetInstance().RemoveOnlineDeviceIdEntryByNetworkId(networkId);
    DHContext::GetInstance().DeleteRealTimeOnlineDeviceNetworkId(networkId);
}

HWTEST_F(OffLineTaskTest, test_add_children_task, TestSize.Level1)
{
    auto task = std::make_shared<OffLineTask>("network_id", "uuid",
        "udid", "dh_id", DHType::CAMERA);
    auto childTask = std::make_shared<OffLineTask>("child_network_id",
        "child_uuid", "child_udid", "child_dh_id", DHType::CAMERA);
    EXPECT_NO_FATAL_FAILURE(task->AddChildrenTask(childTask));
}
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

#include "gtest/gtest.h"

#include "distributed_hardware_errno.h"
#include "distributed_hardware_manager_factory.h"
#include "dh_context.h"
#include "event_handler_factory.h"

using namespace testing::ext;
using namespace testing;

namespace OHOS {
namespace DistributedHardware {
class DhManagerFactoryTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();
};

void DhManagerFactoryTest::SetUp() {}

void DhManagerFactoryTest::TearDown() {}

void DhManagerFactoryTest::SetUpTestCase() {}

void DhManagerFactoryTest::TearDownTestCase() {}

HWTEST_F(DhManagerFactoryTest, SendOnLineEvent_001, TestSize.Level1)
{
    const std::string networkId = "111111";
    const std::string uuid = "222222";
    const std::string udid = "333333";
    // Simulate a re-online arriving while the offline task of the same device is still running:
    // the uuid entry is still registered while the real-time networkId was already removed.
    DHContext::GetInstance().RemoveOnlineDeviceIdEntryByNetworkId(networkId);
    DHContext::GetInstance().DeleteRealTimeOnlineDeviceNetworkId(networkId);
    DHContext::GetInstance().AddOnlineDevice(udid, uuid, networkId);
    int32_t ret = DistributedHardwareManagerFactory::GetInstance().SendOnLineEvent(networkId, uuid, udid,
        0, 0);
    EXPECT_EQ(ret, ERR_DH_FWK_HARDWARE_MANAGER_DEVICE_REPEAT_ONLINE);
    // The online event is rejected, but the real-time record must be restored so that
    // networkId-based queries keep working after the offline task removes the uuid entry.
    EXPECT_EQ(DHContext::GetInstance().IsRealTimeOnlineDevice(networkId), true);
    DHContext::GetInstance().RemoveOnlineDeviceIdEntryByNetworkId(networkId);
    DHContext::GetInstance().DeleteRealTimeOnlineDeviceNetworkId(networkId);
}

HWTEST_F(DhManagerFactoryTest, SendOnLineEvent_002, TestSize.Level1)
{
    // invalid parameters: rejected before any state is touched
    const std::string networkId = "111111";
    const std::string uuid = "222222";
    const std::string udid = "333333";
    DHContext::GetInstance().RemoveOnlineDeviceIdEntryByNetworkId(networkId);
    DHContext::GetInstance().DeleteRealTimeOnlineDeviceNetworkId(networkId);
    int32_t ret = DistributedHardwareManagerFactory::GetInstance().SendOnLineEvent("", uuid, udid, 0, 0);
    EXPECT_EQ(ret, ERR_DH_FWK_PARA_INVALID);
    ret = DistributedHardwareManagerFactory::GetInstance().SendOnLineEvent(networkId, "", udid, 0, 0);
    EXPECT_EQ(ret, ERR_DH_FWK_PARA_INVALID);
    ret = DistributedHardwareManagerFactory::GetInstance().SendOnLineEvent(networkId, uuid, "", 0, 0);
    EXPECT_EQ(ret, ERR_DH_FWK_PARA_INVALID);
    EXPECT_EQ(DHContext::GetInstance().IsRealTimeOnlineDevice(networkId), false);
}

HWTEST_F(DhManagerFactoryTest, SendOnLineEvent_003, TestSize.Level1)
{
    // uninit pending and the device is not registered: the flag gate rejects before the
    // real-time record is touched
    const std::string networkId = "111111";
    const std::string uuid = "222222";
    const std::string udid = "333333";
    DHContext::GetInstance().RemoveOnlineDeviceIdEntryByNetworkId(networkId);
    DHContext::GetInstance().DeleteRealTimeOnlineDeviceNetworkId(networkId);
    DistributedHardwareManagerFactory::GetInstance().flagUnInit_ = true;
    int32_t ret = DistributedHardwareManagerFactory::GetInstance().SendOnLineEvent(networkId, uuid, udid, 0, 0);
    EXPECT_EQ(ret, ERR_DH_FWK_HARDWARE_MANAGER_INIT_FAILED);
    EXPECT_EQ(DHContext::GetInstance().IsRealTimeOnlineDevice(networkId), false);
    DistributedHardwareManagerFactory::GetInstance().flagUnInit_ = false;
}

HWTEST_F(DhManagerFactoryTest, SendOnLineEvent_004, TestSize.Level1)
{
    // uninit pending but an offline task of the device is still in flight (uuid entry present,
    // real-time record removed): the flag gate lets the event through, the real-time record is
    // restored and the event is rejected as a duplicate
    const std::string networkId = "111111";
    const std::string uuid = "222222";
    const std::string udid = "333333";
    DHContext::GetInstance().RemoveOnlineDeviceIdEntryByNetworkId(networkId);
    DHContext::GetInstance().DeleteRealTimeOnlineDeviceNetworkId(networkId);
    DHContext::GetInstance().AddOnlineDevice(udid, uuid, networkId);
    DistributedHardwareManagerFactory::GetInstance().flagUnInit_ = true;
    int32_t ret = DistributedHardwareManagerFactory::GetInstance().SendOnLineEvent(networkId, uuid, udid, 0, 0);
    EXPECT_EQ(ret, ERR_DH_FWK_HARDWARE_MANAGER_DEVICE_REPEAT_ONLINE);
    EXPECT_EQ(DHContext::GetInstance().IsRealTimeOnlineDevice(networkId), true);
    DistributedHardwareManagerFactory::GetInstance().flagUnInit_ = false;
    DHContext::GetInstance().RemoveOnlineDeviceIdEntryByNetworkId(networkId);
    DHContext::GetInstance().DeleteRealTimeOnlineDeviceNetworkId(networkId);
}

HWTEST_F(DhManagerFactoryTest, SendOnLineEvent_005, TestSize.Level1)
{
    // genuine duplicate online (uuid entry and real-time record both present): rejected with
    // the state unchanged
    const std::string networkId = "111111";
    const std::string uuid = "222222";
    const std::string udid = "333333";
    DHContext::GetInstance().RemoveOnlineDeviceIdEntryByNetworkId(networkId);
    DHContext::GetInstance().DeleteRealTimeOnlineDeviceNetworkId(networkId);
    DHContext::GetInstance().AddOnlineDevice(udid, uuid, networkId);
    DHContext::GetInstance().AddRealTimeOnlineDeviceNetworkId(networkId);
    int32_t ret = DistributedHardwareManagerFactory::GetInstance().SendOnLineEvent(networkId, uuid, udid, 0, 0);
    EXPECT_EQ(ret, ERR_DH_FWK_HARDWARE_MANAGER_DEVICE_REPEAT_ONLINE);
    EXPECT_EQ(DHContext::GetInstance().IsRealTimeOnlineDevice(networkId), true);
    DHContext::GetInstance().RemoveOnlineDeviceIdEntryByNetworkId(networkId);
    DHContext::GetInstance().DeleteRealTimeOnlineDeviceNetworkId(networkId);
}

HWTEST_F(DhManagerFactoryTest, TriggerReOnlineIfDeviceOnline_001, TestSize.Level1)
{
    // invalid uuid: returns before querying the trusted device list
    const std::string uuid = "222222";
    EXPECT_NO_FATAL_FAILURE(
        DistributedHardwareManagerFactory::GetInstance().TriggerReOnlineIfDeviceOnline(""));
    EXPECT_EQ(DHContext::GetInstance().IsDeviceOnline(uuid), false);
}

HWTEST_F(DhManagerFactoryTest, TriggerReOnlineIfDeviceOnline_002, TestSize.Level1)
{
    // valid uuid with an empty trusted device list (DM is unavailable in unittest): no state
    // change, no crash. The matched-replay path requires on-device validation.
    const std::string networkId = "111111";
    const std::string uuid = "222222";
    DHContext::GetInstance().AddOnlineDevice("333333", uuid, networkId);
    EXPECT_NO_FATAL_FAILURE(
        DistributedHardwareManagerFactory::GetInstance().TriggerReOnlineIfDeviceOnline(uuid));
    EXPECT_EQ(DHContext::GetInstance().IsDeviceOnline(uuid), true);
    DHContext::GetInstance().RemoveOnlineDeviceIdEntryByNetworkId(networkId);
}

HWTEST_F(DhManagerFactoryTest, CreateSaStatusHandler_001, TestSize.Level1)
{
    DistributedHardwareManagerFactory::GetInstance().saStatusHandler_ = nullptr;
    auto ret = DistributedHardwareManagerFactory::GetInstance().CreateSaStatusHandler();
    EXPECT_EQ(ERR_DH_FWK_POINTER_IS_NULL, ret);

    EventHandlerFactory::GetInstance().Init();
    ret = DistributedHardwareManagerFactory::GetInstance().CreateSaStatusHandler();
    EXPECT_EQ(DH_FWK_SUCCESS, ret);
    EventHandlerFactory::GetInstance().Init();
    DistributedHardwareManagerFactory::GetInstance().DelaySaStatusTask();
}

HWTEST_F(DhManagerFactoryTest, DestroySaStatusHandler_001, TestSize.Level1)
{
    DistributedHardwareManagerFactory::GetInstance().saStatusHandler_ = nullptr;
    auto ret = DistributedHardwareManagerFactory::GetInstance().DestroySaStatusHandler();
    EXPECT_EQ(ERR_DH_FWK_POINTER_IS_NULL, ret);

    DistributedHardwareManagerFactory::GetInstance().DelaySaStatusTask();

    DistributedHardwareManagerFactory::GetInstance().CreateSaStatusHandler();
    ret = DistributedHardwareManagerFactory::GetInstance().DestroySaStatusHandler();
    EXPECT_EQ(DH_FWK_SUCCESS, ret);
    EventHandlerFactory::GetInstance().UnInit();
}

HWTEST_F(DhManagerFactoryTest, Init_001, TestSize.Level1)
{
    auto ret = DistributedHardwareManagerFactory::GetInstance().Init();
    EXPECT_EQ(true, ret);
}
} // namespace DistributedHardware
} // namespace OHOS

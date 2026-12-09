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

#include "access_listener_proxy_test.h"

#include "device_type.h"

using namespace testing::ext;

namespace OHOS {
namespace DistributedHardware {
void AccessListenerProxyTest::SetUpTestCase()
{
}

void AccessListenerProxyTest::TearDownTestCase()
{
}

void AccessListenerProxyTest::SetUp()
{
    stub_ = new MockAccessListenerStub();
    proxy_ = std::make_shared<AccessListenerProxy>(stub_);
}

void AccessListenerProxyTest::TearDown()
{
    proxy_ = nullptr;
    stub_ = nullptr;
}

/**
 * @tc.name: AccessListenerProxyConstructor_001
 * @tc.desc: Verify the AccessListenerProxy constructor
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(AccessListenerProxyTest, AccessListenerProxyConstructor_001, TestSize.Level1)
{
    ASSERT_NE(proxy_, nullptr);
}

/**
 * @tc.name: AccessListenerProxyConstructor_002
 * @tc.desc: Verify the AccessListenerProxy constructor with nullptr
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(AccessListenerProxyTest, AccessListenerProxyConstructor_002, TestSize.Level1)
{
    auto proxy = std::make_shared<AccessListenerProxy>(nullptr);
    ASSERT_NE(proxy, nullptr);
}

/**
 * @tc.name: OnRequestHardwareAccess_001
 * @tc.desc: Verify the OnRequestHardwareAccess function with valid params
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(AccessListenerProxyTest, OnRequestHardwareAccess_001, TestSize.Level1)
{
    ASSERT_NE(proxy_, nullptr);
    std::string requestId = "test_request_id";
    AuthDeviceInfo info;
    info.networkId = "test_network_id";
    info.deviceName = "test_device_name";
    info.deviceType = 1;
    DHType dhType = DHType::CAMERA;
    std::string pkgName = "test_pkg_name";
    EXPECT_NO_FATAL_FAILURE(proxy_->OnRequestHardwareAccess(requestId, info, dhType, pkgName));
}

/**
 * @tc.name: OnRequestHardwareAccess_002
 * @tc.desc: Verify the OnRequestHardwareAccess function with empty params
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(AccessListenerProxyTest, OnRequestHardwareAccess_002, TestSize.Level1)
{
    ASSERT_NE(proxy_, nullptr);
    std::string requestId;
    AuthDeviceInfo info;
    info.networkId = "";
    info.deviceName = "";
    info.deviceType = 0;
    DHType dhType = DHType::UNKNOWN;
    std::string pkgName;
    EXPECT_NO_FATAL_FAILURE(proxy_->OnRequestHardwareAccess(requestId, info, dhType, pkgName));
}

/**
 * @tc.name: OnRequestHardwareAccess_003
 * @tc.desc: Verify the OnRequestHardwareAccess function with null remote
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(AccessListenerProxyTest, OnRequestHardwareAccess_003, TestSize.Level1)
{
    auto proxy = std::make_shared<AccessListenerProxy>(nullptr);
    ASSERT_NE(proxy, nullptr);
    std::string requestId = "test_request_id";
    AuthDeviceInfo info;
    info.networkId = "test_network_id";
    info.deviceName = "test_device_name";
    info.deviceType = 1;
    DHType dhType = DHType::AUDIO;
    std::string pkgName = "test_pkg_name";
    EXPECT_NO_FATAL_FAILURE(proxy->OnRequestHardwareAccess(requestId, info, dhType, pkgName));
}

/**
 * @tc.name: WriteDeviceInfo_001
 * @tc.desc: Verify the WriteDeviceInfo function via OnRequestHardwareAccess
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(AccessListenerProxyTest, WriteDeviceInfo_001, TestSize.Level1)
{
    ASSERT_NE(proxy_, nullptr);
    std::string requestId = "request_id_123";
    AuthDeviceInfo info;
    info.networkId = "network_id_456";
    info.deviceName = "device_name_789";
    info.deviceType = 2;
    DHType dhType = DHType::SCREEN;
    std::string pkgName = "pkg_name_abc";
    EXPECT_NO_FATAL_FAILURE(proxy_->OnRequestHardwareAccess(requestId, info, dhType, pkgName));
}
} // namespace DistributedHardware
} // namespace OHOS

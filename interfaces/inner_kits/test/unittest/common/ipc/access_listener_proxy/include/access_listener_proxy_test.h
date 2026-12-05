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

#ifndef OHOS_ACCESS_LISTENER_PROXY_TEST_H
#define OHOS_ACCESS_LISTENER_PROXY_TEST_H

#include <gtest/gtest.h>

#include "access_listener_proxy.h"
#include "distributed_hardware_errno.h"
#include "iaccess_listener.h"
#include "iremote_stub.h"

namespace OHOS {
namespace DistributedHardware {
class MockAccessListenerStub final : public IRemoteStub<IAccessListener> {
public:
    void OnRequestHardwareAccess(const std::string &requestId, AuthDeviceInfo info,
        const DHType dhType, const std::string &pkgName) override
    {
        (void)requestId;
        (void)info;
        (void)dhType;
        (void)pkgName;
    }
};

class AccessListenerProxyTest final : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;

    sptr<MockAccessListenerStub> stub_ = nullptr;
    std::shared_ptr<AccessListenerProxy> proxy_ = nullptr;
};
} // namespace DistributedHardware
} // namespace OHOS
#endif // OHOS_ACCESS_LISTENER_PROXY_TEST_H

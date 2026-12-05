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

#ifndef OHOS_GET_DH_DESCRIPTORS_CALLBACK_STUB_TEST_H
#define OHOS_GET_DH_DESCRIPTORS_CALLBACK_STUB_TEST_H

#include <gtest/gtest.h>

#include "distributed_hardware_errno.h"
#include "get_dh_descriptors_callback_stub.h"
#include "iget_dh_descriptors_callback.h"

namespace OHOS {
namespace DistributedHardware {
class MockGetDhDescriptorsCallbackStub final : public GetDhDescriptorsCallbackStub {
public:
    MockGetDhDescriptorsCallbackStub() = default;
    virtual ~MockGetDhDescriptorsCallbackStub() = default;
    void OnSuccess(const std::string &networkId, const std::vector<DHDescriptor> &descriptors,
        EnableStep enableStep) override
    {
        (void)networkId;
        (void)descriptors;
        (void)enableStep;
    }
    void OnError(const std::string &networkId, int32_t error) override
    {
        (void)networkId;
        (void)error;
    }
};

class GetDhDescriptorsCallbackStubTest final : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;

    std::shared_ptr<MockGetDhDescriptorsCallbackStub> stub_ = nullptr;
};
} // namespace DistributedHardware
} // namespace OHOS
#endif // OHOS_GET_DH_DESCRIPTORS_CALLBACK_STUB_TEST_H

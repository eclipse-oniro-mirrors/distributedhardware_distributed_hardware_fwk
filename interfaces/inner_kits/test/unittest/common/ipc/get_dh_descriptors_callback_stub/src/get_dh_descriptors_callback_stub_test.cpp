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

#include "get_dh_descriptors_callback_stub_test.h"

#include "constants.h"
#include "device_type.h"

using namespace testing::ext;

namespace OHOS {
namespace DistributedHardware {
void GetDhDescriptorsCallbackStubTest::SetUpTestCase()
{
}

void GetDhDescriptorsCallbackStubTest::TearDownTestCase()
{
}

void GetDhDescriptorsCallbackStubTest::SetUp()
{
    stub_ = std::make_shared<MockGetDhDescriptorsCallbackStub>();
}

void GetDhDescriptorsCallbackStubTest::TearDown()
{
    stub_ = nullptr;
}

/**
 * @tc.name: GetDhDescriptorsCallbackStubConstructor_001
 * @tc.desc: Verify the GetDhDescriptorsCallbackStub constructor
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(GetDhDescriptorsCallbackStubTest, GetDhDescriptorsCallbackStubConstructor_001, TestSize.Level1)
{
    ASSERT_NE(stub_, nullptr);
}

/**
 * @tc.name: OnRemoteRequest_001
 * @tc.desc: Verify the OnRemoteRequest function with invalid token
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(GetDhDescriptorsCallbackStubTest, OnRemoteRequest_001, TestSize.Level1)
{
    ASSERT_NE(stub_, nullptr);
    uint32_t code = static_cast<uint32_t>(IGetDhDescriptorsCallback::Message::ON_SUCCESS);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    EXPECT_EQ(ERR_INVALID_DATA, stub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_002
 * @tc.desc: Verify the OnRemoteRequest function with ON_SUCCESS
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(GetDhDescriptorsCallbackStubTest, OnRemoteRequest_002, TestSize.Level1)
{
    ASSERT_NE(stub_, nullptr);
    uint32_t code = static_cast<uint32_t>(IGetDhDescriptorsCallback::Message::ON_SUCCESS);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(stub_->GetDescriptor());
    std::string networkId = "test_network_id";
    data.WriteString(networkId);
    data.WriteUint32(0);
    data.WriteUint32(static_cast<uint32_t>(EnableStep::ENABLE_SOURCE));
    EXPECT_EQ(DH_FWK_SUCCESS, stub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_003
 * @tc.desc: Verify the OnRemoteRequest function with ON_SUCCESS and descriptors
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(GetDhDescriptorsCallbackStubTest, OnRemoteRequest_003, TestSize.Level1)
{
    ASSERT_NE(stub_, nullptr);
    uint32_t code = static_cast<uint32_t>(IGetDhDescriptorsCallback::Message::ON_SUCCESS);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(stub_->GetDescriptor());
    std::string networkId = "test_network_id";
    data.WriteString(networkId);
    data.WriteUint32(2);
    data.WriteUint32(static_cast<uint32_t>(DHType::CAMERA));
    data.WriteString("dhId_001");
    data.WriteUint32(static_cast<uint32_t>(DHType::AUDIO));
    data.WriteString("dhId_002");
    data.WriteUint32(static_cast<uint32_t>(EnableStep::ENABLE_SINK));
    EXPECT_EQ(DH_FWK_SUCCESS, stub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_004
 * @tc.desc: Verify the OnRemoteRequest function with ON_ERROR
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(GetDhDescriptorsCallbackStubTest, OnRemoteRequest_004, TestSize.Level1)
{
    ASSERT_NE(stub_, nullptr);
    uint32_t code = static_cast<uint32_t>(IGetDhDescriptorsCallback::Message::ON_ERROR);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(stub_->GetDescriptor());
    std::string networkId = "test_network_id";
    int32_t error = -1;
    data.WriteString(networkId);
    data.WriteInt32(error);
    EXPECT_EQ(DH_FWK_SUCCESS, stub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_005
 * @tc.desc: Verify the OnRemoteRequest function with unknown code
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(GetDhDescriptorsCallbackStubTest, OnRemoteRequest_005, TestSize.Level1)
{
    ASSERT_NE(stub_, nullptr);
    uint32_t code = 9999;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(stub_->GetDescriptor());
    EXPECT_NE(DH_FWK_SUCCESS, stub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_006
 * @tc.desc: Verify the OnRemoteRequest function with invalid descriptor size
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(GetDhDescriptorsCallbackStubTest, OnRemoteRequest_006, TestSize.Level1)
{
    ASSERT_NE(stub_, nullptr);
    uint32_t code = static_cast<uint32_t>(IGetDhDescriptorsCallback::Message::ON_SUCCESS);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(stub_->GetDescriptor());
    std::string networkId = "test_network_id";
    data.WriteString(networkId);
    data.WriteUint32(MAX_DH_DESCRIPTOR_ARRAY_SIZE + 1);
    data.WriteUint32(static_cast<uint32_t>(EnableStep::ENABLE_SOURCE));
    EXPECT_EQ(DH_FWK_SUCCESS, stub_->OnRemoteRequest(code, data, reply, option));
}
} // namespace DistributedHardware
} // namespace OHOS

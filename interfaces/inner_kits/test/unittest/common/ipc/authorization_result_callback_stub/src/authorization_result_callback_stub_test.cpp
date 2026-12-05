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

#include "authorization_result_callback_stub_test.h"

using namespace testing::ext;

namespace OHOS {
namespace DistributedHardware {
void AuthorizationResultCallbackStubTest::SetUpTestCase()
{
}

void AuthorizationResultCallbackStubTest::TearDownTestCase()
{
}

void AuthorizationResultCallbackStubTest::SetUp()
{
    stub_ = std::make_shared<MockAuthorizationResultCallbackStub>();
}

void AuthorizationResultCallbackStubTest::TearDown()
{
    stub_ = nullptr;
}

/**
 * @tc.name: AuthorizationResultCallbackStubConstructor_001
 * @tc.desc: Verify the AuthorizationResultCallbackStub constructor
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(AuthorizationResultCallbackStubTest, AuthorizationResultCallbackStubConstructor_001, TestSize.Level1)
{
    ASSERT_NE(stub_, nullptr);
}

/**
 * @tc.name: OnRemoteRequest_001
 * @tc.desc: Verify the OnRemoteRequest function with invalid token
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(AuthorizationResultCallbackStubTest, OnRemoteRequest_001, TestSize.Level1)
{
    ASSERT_NE(stub_, nullptr);
    uint32_t code = static_cast<uint32_t>(IAuthorizationResultCallback::Message::ON_AUTHORIZATION_RESULT);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    EXPECT_EQ(ERR_INVALID_DATA, stub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_002
 * @tc.desc: Verify the OnRemoteRequest function with valid token and ON_AUTHORIZATION_RESULT
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(AuthorizationResultCallbackStubTest, OnRemoteRequest_002, TestSize.Level1)
{
    ASSERT_NE(stub_, nullptr);
    uint32_t code = static_cast<uint32_t>(IAuthorizationResultCallback::Message::ON_AUTHORIZATION_RESULT);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(stub_->GetDescriptor());
    std::string networkId = "test_network_id";
    std::string requestId = "test_request_id";
    data.WriteString(networkId);
    data.WriteString(requestId);
    EXPECT_EQ(DH_FWK_SUCCESS, stub_->OnRemoteRequest(code, data, reply, option));
}

/**
 * @tc.name: OnRemoteRequest_003
 * @tc.desc: Verify the OnRemoteRequest function with unknown code
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(AuthorizationResultCallbackStubTest, OnRemoteRequest_003, TestSize.Level1)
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
 * @tc.name: OnRemoteRequest_004
 * @tc.desc: Verify the OnRemoteRequest function with empty networkId and requestId
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(AuthorizationResultCallbackStubTest, OnRemoteRequest_004, TestSize.Level1)
{
    ASSERT_NE(stub_, nullptr);
    uint32_t code = static_cast<uint32_t>(IAuthorizationResultCallback::Message::ON_AUTHORIZATION_RESULT);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(stub_->GetDescriptor());
    data.WriteString("");
    data.WriteString("");
    EXPECT_EQ(DH_FWK_SUCCESS, stub_->OnRemoteRequest(code, data, reply, option));
}
} // namespace DistributedHardware
} // namespace OHOS

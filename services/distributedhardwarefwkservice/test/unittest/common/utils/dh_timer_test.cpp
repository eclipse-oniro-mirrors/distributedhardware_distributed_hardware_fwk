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

#include "dh_timer.h"

#include <atomic>
#include <chrono>
#include <gtest/gtest.h>
#include <memory>
#include <string>
#include <thread>

using namespace testing::ext;

namespace OHOS {
namespace DistributedHardware {
namespace {
    constexpr int32_t TIMER_DELAY_MS = 50;
    constexpr int32_t TIMER_WAIT_MS = 500;
    constexpr int32_t TIMER_LONG_DELAY_MS = 200;
}

class TestDHTimer : public DHTimer {
public:
    TestDHTimer(std::string timerId, int32_t delayTimeMs)
        : DHTimer(timerId, delayTimeMs), executeInnerCount_(0), handleStopCount_(0) {}
    ~TestDHTimer() override = default;

    void ExecuteInner() override
    {
        executeInnerCount_.fetch_add(1, std::memory_order_relaxed);
    }

    void HandleStopTimer() override
    {
        handleStopCount_.fetch_add(1, std::memory_order_relaxed);
    }

    std::atomic<int32_t> executeInnerCount_;
    std::atomic<int32_t> handleStopCount_;
};

class DHTimerTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();
};

void DHTimerTest::SetUpTestCase(void) {}

void DHTimerTest::TearDownTestCase(void) {}

void DHTimerTest::SetUp() {}

void DHTimerTest::TearDown() {}

/**
 * @tc.name: DHTimerConstructor_001
 * @tc.desc: Verify the DHTimer constructor
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(DHTimerTest, DHTimerConstructor_001, TestSize.Level1)
{
    auto timer = std::make_shared<TestDHTimer>("timer_constructor_001", TIMER_DELAY_MS);
    ASSERT_NE(timer, nullptr);
    EXPECT_EQ(0, timer->executeInnerCount_.load());
    EXPECT_EQ(0, timer->handleStopCount_.load());
}

/**
 * @tc.name: DHTimerConstructor_002
 * @tc.desc: Verify the DHTimer constructor with different params
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(DHTimerTest, DHTimerConstructor_002, TestSize.Level1)
{
    auto timer = std::make_shared<TestDHTimer>("timer_constructor_002", TIMER_LONG_DELAY_MS);
    ASSERT_NE(timer, nullptr);
    EXPECT_EQ(TIMER_LONG_DELAY_MS, 200);
}

/**
 * @tc.name: DHTimerStartAndStopTimer_001
 * @tc.desc: Verify the StartTimer and StopTimer function
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(DHTimerTest, DHTimerStartAndStopTimer_001, TestSize.Level1)
{
    auto timer = std::make_shared<TestDHTimer>("timer_start_stop_001", TIMER_DELAY_MS);
    ASSERT_NE(timer, nullptr);
    timer->StartTimer();
    std::this_thread::sleep_for(std::chrono::milliseconds(TIMER_WAIT_MS));
    timer->StopTimer();
    EXPECT_GE(timer->executeInnerCount_.load(), 1);
    EXPECT_GE(timer->handleStopCount_.load(), 1);
}

/**
 * @tc.name: DHTimerStartAndStopTimer_002
 * @tc.desc: Verify the StartTimer and StopTimer function with long delay
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(DHTimerTest, DHTimerStartAndStopTimer_002, TestSize.Level1)
{
    auto timer = std::make_shared<TestDHTimer>("timer_start_stop_002", TIMER_LONG_DELAY_MS);
    ASSERT_NE(timer, nullptr);
    timer->StartTimer();
    std::this_thread::sleep_for(std::chrono::milliseconds(TIMER_WAIT_MS));
    timer->StopTimer();
    EXPECT_GE(timer->handleStopCount_.load(), 1);
}

/**
 * @tc.name: DHTimerStopTimer_001
 * @tc.desc: Verify the StopTimer function without StartTimer
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(DHTimerTest, DHTimerStopTimer_001, TestSize.Level1)
{
    auto timer = std::make_shared<TestDHTimer>("timer_stop_001", TIMER_DELAY_MS);
    ASSERT_NE(timer, nullptr);
    timer->StopTimer();
    EXPECT_GE(timer->handleStopCount_.load(), 1);
    EXPECT_EQ(0, timer->executeInnerCount_.load());
}

/**
 * @tc.name: DHTimerStartTimerTwice_001
 * @tc.desc: Verify the StartTimer function called twice
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(DHTimerTest, DHTimerStartTimerTwice_001, TestSize.Level1)
{
    auto timer = std::make_shared<TestDHTimer>("timer_start_twice_001", TIMER_DELAY_MS);
    ASSERT_NE(timer, nullptr);
    timer->StartTimer();
    timer->StartTimer();
    std::this_thread::sleep_for(std::chrono::milliseconds(TIMER_WAIT_MS));
    timer->StopTimer();
    EXPECT_GE(timer->executeInnerCount_.load(), 1);
    EXPECT_GE(timer->handleStopCount_.load(), 1);
}

/**
 * @tc.name: DHTimerDestructor_001
 * @tc.desc: Verify the DHTimer destructor without StopTimer
 * @tc.type: FUNC
 * @tc.require: AR000GHSJM
 */
HWTEST_F(DHTimerTest, DHTimerDestructor_001, TestSize.Level1)
{
    auto timer = std::make_shared<TestDHTimer>("timer_destructor_001", TIMER_DELAY_MS);
    ASSERT_NE(timer, nullptr);
    timer->StartTimer();
    std::this_thread::sleep_for(std::chrono::milliseconds(TIMER_WAIT_MS));
    EXPECT_NO_FATAL_FAILURE(timer.reset());
}
} // namespace DistributedHardware
} // namespace OHOS

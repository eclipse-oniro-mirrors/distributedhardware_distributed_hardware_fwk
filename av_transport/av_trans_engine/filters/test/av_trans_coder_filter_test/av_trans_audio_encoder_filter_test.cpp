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

#include "av_trans_audio_encoder_filter_test.h"
#include "av_trans_audio_decoder_filter.h"
#include "av_trans_log.h"
#include "av_sync_utils.h"
#include "softbus_channel_adapter.h"
#include "native_avmagic.h"
#include "av_trans_constants.h"
#include <chrono>
#include <thread>

using namespace testing::ext;
using namespace OHOS::DistributedHardware;
using namespace std;

namespace OHOS {
namespace DistributedHardware {

const std::string FILTERNAME = "audioEnc";
static constexpr int32_t DEFAULT_BUFFER_NUM = 8;
const std::string INPUT_BUFFERQUEUE_NAME = "AvTransEncoderBufferQueue";

class AudioFilterEncCallback : public Pipeline::FilterLinkCallback {
public:
    explicit AudioFilterEncCallback(std::shared_ptr<Pipeline::AudioEncoderFilter> filter)
        : inputFilter_(std::move(filter)) {}
    ~AudioFilterEncCallback() = default;

    void OnLinkedResult(const sptr<Media::AVBufferQueueProducer> &queue,
                        std::shared_ptr<Media::Meta> &meta) override
    {
        if (auto filter = inputFilter_.lock()) {
            filter->OnLinkedResult(queue, meta);
        } else {
            AVTRANS_LOGE("Invalid inputfilter");
        }
    }
    void OnUnlinkedResult(std::shared_ptr<Media::Meta> &meta) override
    {
        if (auto filter = inputFilter_.lock()) {
            filter->OnUnLinkedResult(meta);
        } else {
            AVTRANS_LOGE("Invalid inputfilter");
        }
    }
    void OnUpdatedResult(std::shared_ptr<Media::Meta> &meta) override
    {
        if (auto filter = inputFilter_.lock()) {
            filter->OnUpdatedResult(meta);
        } else {
            AVTRANS_LOGE("Invalid inputfilter");
        }
    }

private:
    std::weak_ptr<Pipeline::AudioEncoderFilter> inputFilter_{};
};

void AvTransportAudioEncoderFilterTest::SetUp()
{
}

void AvTransportAudioEncoderFilterTest::TearDown()
{
}

void AvTransportAudioEncoderFilterTest::SetUpTestCase()
{
}

void AvTransportAudioEncoderFilterTest::TearDownTestCase()
{
}

HWTEST_F(AvTransportAudioEncoderFilterTest, PrepareInputBufferQueue_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
            Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);
    Status ret = avAudioEncoderTest->PrepareInputBufferQueue();
    EXPECT_EQ(Status::OK, ret);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, StartAudioCodec_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
            Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);
    Status ret = avAudioEncoderTest->StartAudioCodec();
    EXPECT_EQ(Status::ERROR_NULL_POINTER, ret);

    // Create Audio Codec
    avAudioEncoderTest->initEncParams_.codecType = Pipeline::AudioCodecType::AUDIO_CODEC_AAC;
    ret = avAudioEncoderTest->CreateAudioCodec();
    EXPECT_EQ(Status::OK, ret);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, StartAudioCodec_002, testing::ext::TestSize.Level1)
{
    DAudioAccessConfigManager::GetInstance().ClearAccessConfig();
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
            Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);

    // Create Audio Codec
    avAudioEncoderTest->initEncParams_.codecType = Pipeline::AudioCodecType::AUDIO_CODEC_AAC;
    avAudioEncoderTest->CreateAudioCodec();
    std::string networkId = "0";
    DAudioAccessConfigManager::GetInstance().currentNetworkId_ = networkId;
    int32_t timeOutMs = 3000;
    Status ret = avAudioEncoderTest->StartAudioCodec();
    std::this_thread::sleep_for(std::chrono::milliseconds(timeOutMs));
    EXPECT_EQ(Status::ERROR_INVALID_OPERATION, ret);
    ret = avAudioEncoderTest->StartAudioCodec();
    DAudioAccessConfigManager::GetInstance().SetAuthorizationGranted(networkId, false);
    EXPECT_EQ(Status::ERROR_INVALID_OPERATION, ret);
    ret = avAudioEncoderTest->StartAudioCodec();
    DAudioAccessConfigManager::GetInstance().SetAuthorizationGranted(networkId, true);
    EXPECT_EQ(Status::ERROR_INVALID_OPERATION, ret);
    DAudioAccessConfigManager::GetInstance().currentNetworkId_ = "";
    ret = avAudioEncoderTest->StartAudioCodec();
    EXPECT_EQ(Status::ERROR_INVALID_OPERATION, ret);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, StopAudioCodec_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
            Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);
    Status ret = avAudioEncoderTest->StopAudioCodec();
    EXPECT_EQ(Status::ERROR_NULL_POINTER, ret);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, ReleaseAudioCodec_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
            Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);
    Status ret = avAudioEncoderTest->ReleaseAudioCodec();
    EXPECT_EQ(Status::ERROR_NULL_POINTER, ret);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, ConfigureAudioCodec_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
            Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);
    Pipeline::AEncInitParams encInitParams;
    Status ret = avAudioEncoderTest->ConfigureAudioCodec(encInitParams);
    EXPECT_EQ(Status::ERROR_INVALID_PARAMETER, ret);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, CreateAudioCodec_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
            Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);
    avAudioEncoderTest->initEncParams_.codecType = Pipeline::AudioCodecType::AUDIO_CODEC_AAC;
    Status ret = avAudioEncoderTest->CreateAudioCodec();
    EXPECT_EQ(Status::OK, ret);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, CheckDecoderFormat_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
            Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);
    Pipeline::AEncInitParams encInitParams;
    Status ret = avAudioEncoderTest->CheckEncoderFormat(encInitParams);
    EXPECT_EQ(Status::ERROR_INVALID_PARAMETER, ret);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, SetDecoderFormat_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
            Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);
    Pipeline::AEncInitParams encInitParams;
    Status ret = avAudioEncoderTest->SetEncoderFormat(encInitParams);
    EXPECT_EQ(Status::ERROR_INVALID_PARAMETER, ret);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, ProcessData_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
            Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);
    std::shared_ptr<Media::AVBuffer> audioData;
    Status ret = avAudioEncoderTest->ProcessData(audioData, 0, nullptr);
    EXPECT_EQ(Status::ERROR_INVALID_OPERATION, ret);

    // initial codeMem
    OH_AVBuffer *codecMem = nullptr;
    ret = avAudioEncoderTest->ProcessData(audioData, 0, codecMem);
    delete codecMem;
    EXPECT_EQ(Status::ERROR_INVALID_OPERATION, ret);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, OnEncInputBufferAvailable_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
            Pipeline::FilterType::FILTERTYPE_AENC);
    avAudioEncoderTest->OnEncInputBufferAvailable(1, nullptr);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, OnEncOutputBufferAvailable_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
            Pipeline::FilterType::FILTERTYPE_AENC);
    avAudioEncoderTest->OnEncOutputBufferAvailable(1, nullptr);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, DoPrepare_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
            Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);
    Status ret = avAudioEncoderTest->DoPrepare();
    EXPECT_NE(Status::OK, ret);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, DoStart_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
            Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);
    Status ret = avAudioEncoderTest->DoStart();
    EXPECT_NE(Status::OK, ret);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, DoStop_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
            Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);
    Status ret = avAudioEncoderTest->DoStop();
    EXPECT_NE(Status::OK, ret);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, DoFlush_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
            Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);
    Status ret = avAudioEncoderTest->DoFlush();
    EXPECT_NE(Status::OK, ret);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, DoRelease_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
            Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);
    Status ret = avAudioEncoderTest->DoRelease();
    EXPECT_NE(Status::OK, ret);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, DoProcessInputBuffer_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
            Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);

    Status ret = avAudioEncoderTest->DoProcessInputBuffer(1, true);
    EXPECT_EQ(Status::ERROR_NULL_POINTER, ret);

    avAudioEncoderTest->inputBufferQueue_ = Media::AVBufferQueue::Create(DEFAULT_BUFFER_NUM,
                                                                          Media::MemoryType::VIRTUAL_MEMORY,
                                                                          INPUT_BUFFERQUEUE_NAME);
    ret = avAudioEncoderTest->DoProcessInputBuffer(1, true);
    EXPECT_EQ(Status::ERROR_NULL_POINTER, ret);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, LinkNext_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
            Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);
    Status ret = avAudioEncoderTest->LinkNext(nullptr, Pipeline::StreamType::STREAMTYPE_RAW_AUDIO);
    EXPECT_EQ(Status::ERROR_NULL_POINTER, ret);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, OnLinked_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
            Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);
    Status ret = avAudioEncoderTest->OnLinked(Pipeline::StreamType::STREAMTYPE_RAW_AUDIO, nullptr, nullptr);
    EXPECT_EQ(Status::ERROR_NULL_POINTER, ret);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, DoInitAfterLink_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    Status status = avAudioEncoderTest->DoInitAfterLink();
    EXPECT_EQ(status, Status::OK);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, DoPause_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    Status status = avAudioEncoderTest->DoPause();
    EXPECT_EQ(status, Status::OK);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, DoPauseDragging_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    Status status = avAudioEncoderTest->DoPauseDragging();
    EXPECT_EQ(status, Status::OK);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, DoResume_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    Status status = avAudioEncoderTest->DoResume();
    EXPECT_EQ(status, Status::OK);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, DoResumeDragging_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    Status status = avAudioEncoderTest->DoResumeDragging();
    EXPECT_EQ(status, Status::OK);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, DoProcessOutputBuffer_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    EXPECT_EQ(avAudioEncoderTest->DoProcessOutputBuffer(0, false, false, 0, 0), Status::OK);
    EXPECT_EQ(avAudioEncoderTest->DoProcessOutputBuffer(-1, false, false, 0, 0), Status::OK);
    EXPECT_EQ(avAudioEncoderTest->DoProcessOutputBuffer(0, false, false,
                                                         std::numeric_limits<uint32_t>::max(), 0),
              Status::OK);
    EXPECT_EQ(avAudioEncoderTest->DoProcessOutputBuffer(0, false, false,
                                                         0, std::numeric_limits<int64_t>::max()),
              Status::OK);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, SetParameter_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    std::shared_ptr<Media::Meta> meta = std::make_shared<Media::Meta>();
    avAudioEncoderTest->SetParameter(meta);
    EXPECT_EQ(avAudioEncoderTest->meta_, meta);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, LinkNext_002, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    std::shared_ptr<Pipeline::AudioEncoderFilter> nextFilter =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    Status ret = avAudioEncoderTest->LinkNext(nextFilter, Pipeline::StreamType::STREAMTYPE_DECODED_AUDIO);
    EXPECT_EQ(ret, Status::ERROR_NULL_POINTER);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, UpdateNext_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    std::shared_ptr<Pipeline::AudioEncoderFilter> nextFilter =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    Status status = avAudioEncoderTest->UpdateNext(nextFilter, Pipeline::StreamType::STREAMTYPE_DECODED_AUDIO);
    EXPECT_EQ(status, Status::OK);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, UnLinkNext_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    Status status = avAudioEncoderTest->UnLinkNext(nullptr, Pipeline::StreamType::STREAMTYPE_DECODED_AUDIO);
    EXPECT_EQ(status, Status::OK);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, OnLinked_002, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    Pipeline::StreamType inType = Pipeline::StreamType::STREAMTYPE_DECODED_AUDIO;
    std::shared_ptr<Media::Meta> meta = std::make_shared<Media::Meta>();
    std::shared_ptr<AudioFilterEncCallback> callback = std::make_shared<AudioFilterEncCallback>(avAudioEncoderTest);
    Status status = avAudioEncoderTest->OnLinked(inType, meta, callback);
    EXPECT_EQ(status, Status::OK);
    status = avAudioEncoderTest->OnLinked(inType, meta, nullptr);
    EXPECT_EQ(status, Status::ERROR_NULL_POINTER);
    status = avAudioEncoderTest->OnLinked(inType, nullptr, callback);
    EXPECT_EQ(status, Status::ERROR_NULL_POINTER);
    meta->SetData(Media::Tag::MIME_TYPE, Pipeline::AudioCodecType::AUDIO_CODEC_OPUS);
    status = avAudioEncoderTest->OnLinked(inType, meta, callback);
    EXPECT_EQ(status, Status::OK);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, OnUpdated_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    std::shared_ptr<Media::Meta> meta = std::make_shared<Media::Meta>();
    std::shared_ptr<AudioFilterEncCallback> callback = std::make_shared<AudioFilterEncCallback>(avAudioEncoderTest);
    Status status = avAudioEncoderTest->OnUpdated(Pipeline::StreamType::STREAMTYPE_DECODED_AUDIO, meta, callback);
    EXPECT_EQ(status, Status::OK);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, OnUnLinked_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    auto status = avAudioEncoderTest->OnUnLinked(Pipeline::StreamType::STREAMTYPE_DECODED_AUDIO, nullptr);
    EXPECT_EQ(status, Status::OK);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, OnLinkedResult_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    sptr<Media::AVBufferQueueProducer> queue = nullptr;
    std::shared_ptr<Media::Meta> meta = nullptr;
    avAudioEncoderTest->OnLinkedResult(queue, meta);
    EXPECT_EQ(avAudioEncoderTest->outputProducer_, nullptr);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, OnUnLinkedResult_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Media::Meta> meta = std::make_shared<Media::Meta>();
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);
    avAudioEncoderTest->OnUnLinkedResult(meta);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, OnUpdatedResult_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Media::Meta> meta = std::make_shared<Media::Meta>();
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);
    avAudioEncoderTest->OnUpdatedResult(meta);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, ConfigureAudioCodec_002, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    Pipeline::AEncInitParams initParams;
    Status status = avAudioEncoderTest->ConfigureAudioCodec(initParams);
    EXPECT_EQ(status, Status::ERROR_INVALID_PARAMETER);
    initParams = {};
    status = avAudioEncoderTest->ConfigureAudioCodec(initParams);
    EXPECT_EQ(status, Status::ERROR_INVALID_PARAMETER);
    avAudioEncoderTest->audioEncoder_ = nullptr;
    status = avAudioEncoderTest->ConfigureAudioCodec(initParams);
    EXPECT_EQ(status, Status::ERROR_INVALID_PARAMETER);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, SetEncoderFormat_002, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);
    Pipeline::AEncInitParams encInitParams;
    encInitParams.channel = 2;
    encInitParams.sampleRate = 44100;
    encInitParams.sampleDepth = MediaAVCodec::AudioSampleFormat::SAMPLE_U8;
    Status status = avAudioEncoderTest->SetEncoderFormat(encInitParams);
    EXPECT_EQ(status, Status::ERROR_NULL_POINTER);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, SetEncoderFormat_003, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);
    Pipeline::AEncInitParams encInitParams;
    encInitParams.channel = 2;
    encInitParams.sampleRate = 44100;
    encInitParams.sampleDepth = MediaAVCodec::AudioSampleFormat::SAMPLE_U8;
    encInitParams.codecType = Pipeline::AudioCodecType::AUDIO_CODEC_OPUS;
    OH_AVCodec audioEncoder(AVMagic::AVCODEC_MAGIC_AUDIO_ENCODER);
    avAudioEncoderTest->audioEncoder_ = &audioEncoder;
    Status status = avAudioEncoderTest->SetEncoderFormat(encInitParams);
    avAudioEncoderTest->audioEncoder_ = nullptr;
    EXPECT_EQ(status, Status::ERROR_INVALID_OPERATION);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, CheckEncoderFormat_002, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    Pipeline::AEncInitParams initParams;
    initParams.channel = 2;
    initParams.sampleRate = 44100;
    initParams.sampleDepth = MediaAVCodec::AudioSampleFormat::SAMPLE_U8;
    Status status = avAudioEncoderTest->CheckEncoderFormat(initParams);
    EXPECT_EQ(status, Status::OK);

    initParams.channel = 0;
    initParams.sampleRate = 44100;
    initParams.sampleDepth = MediaAVCodec::AudioSampleFormat::SAMPLE_U8;
    status = avAudioEncoderTest->CheckEncoderFormat(initParams);
    EXPECT_EQ(status, Status::ERROR_INVALID_PARAMETER);

    initParams.channel = 2;
    initParams.sampleRate = 1000;
    initParams.sampleDepth = MediaAVCodec::AudioSampleFormat::SAMPLE_U8;
    status = avAudioEncoderTest->CheckEncoderFormat(initParams);
    EXPECT_EQ(status, Status::ERROR_INVALID_PARAMETER);

    initParams.channel = 2;
    initParams.sampleRate = 1000;
    initParams.sampleDepth = MediaAVCodec::AudioSampleFormat::INVALID_WIDTH;
    status = avAudioEncoderTest->CheckEncoderFormat(initParams);
    EXPECT_EQ(status, Status::ERROR_INVALID_PARAMETER);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, InputEncodeAudioData_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> filter =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    filter->isEncoderRunning_.store(true);
    std::shared_ptr<Media::AVBuffer> audioData = std::make_shared<Media::AVBuffer>();
    filter->inputDataBufferQueue_.push(audioData);
    OH_AVBuffer *codecMem = new OH_AVBuffer(audioData);
    filter->codecBufQueue_.push(codecMem);
    filter->codecIndexQueue_.push(1);
    filter->InputEncodeAudioData();
    EXPECT_TRUE(filter->inputConsumer_ == nullptr);
    delete codecMem;
}

HWTEST_F(AvTransportAudioEncoderFilterTest, ProcessData_002, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);
    avAudioEncoderTest->isEncoderRunning_.store(true);
    OH_AVCodec audioDecoder(AVMagic::AVCODEC_MAGIC_AUDIO_ENCODER);
    avAudioEncoderTest->audioEncoder_ = &audioDecoder;
    std::shared_ptr<Media::AVBuffer> audioData = std::make_shared<Media::AVBuffer>();
    Status status = avAudioEncoderTest->ProcessData(audioData, 0, nullptr);
    avAudioEncoderTest->isEncoderRunning_.store(false);
    avAudioEncoderTest->audioEncoder_ = nullptr;
    EXPECT_EQ(Status::ERROR_NULL_POINTER, status);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, OnEncError_001, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> filter =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    int32_t normalErrorCode = 100;
    filter->OnEncError(normalErrorCode);
    EXPECT_FALSE(filter->isEncoderRunning_.load());
    int32_t boundaryErrorCode = -1;
    filter->OnEncError(boundaryErrorCode);
    EXPECT_FALSE(filter->isEncoderRunning_.load());
}

HWTEST_F(AvTransportAudioEncoderFilterTest, OnEncOutputFormatChanged, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> filter =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(filter != nullptr);
    OH_AVFormat *nullFormat = nullptr;
    filter->OnEncOutputFormatChanged(nullFormat);
    OH_AVFormat *validFormat = new (std::nothrow) OH_AVFormat();
    filter->OnEncOutputFormatChanged(validFormat);
    delete validFormat;
}

HWTEST_F(AvTransportAudioEncoderFilterTest, OnEncInputBufferAvailable_002, testing::ext::TestSize.Level1)
{
    std::shared_ptr<Pipeline::AudioEncoderFilter> filter =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
                                                       Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(filter != nullptr);
    OH_AVBuffer *nullBuffer = nullptr;
    std::shared_ptr<Media::AVBuffer> audioData = std::make_shared<Media::AVBuffer>();
    filter->OnEncInputBufferAvailable(0, nullBuffer);
    for (int i = 0; i < 10; i++)
    {
        OH_AVBuffer *buffer = new OH_AVBuffer(audioData);
        filter->OnEncInputBufferAvailable(i, buffer);
        delete buffer;
    }
    OH_AVBuffer *normalBuffer = new OH_AVBuffer(audioData);
    filter->OnEncInputBufferAvailable(10, normalBuffer);
    delete normalBuffer;
}

HWTEST_F(AvTransportAudioEncoderFilterTest, StartAudioCodec_003, testing::ext::TestSize.Level1)
{
    DAudioAccessConfigManager::GetInstance().ClearAccessConfig();
    DAudioAccessConfigManager::GetInstance().SetSkipEncoderAuth(true);
    std::shared_ptr<Pipeline::AudioEncoderFilter> avAudioEncoderTest =
        std::make_shared<Pipeline::AudioEncoderFilter>("builtin.recorder.audioencoderfilter",
            Pipeline::FilterType::FILTERTYPE_AENC);
    ASSERT_TRUE(avAudioEncoderTest != nullptr);
    avAudioEncoderTest->initEncParams_.codecType = Pipeline::AudioCodecType::AUDIO_CODEC_AAC;
    avAudioEncoderTest->CreateAudioCodec();
    std::string networkId = "0";
    DAudioAccessConfigManager::GetInstance().currentNetworkId_ = networkId;
    auto t0 = std::chrono::steady_clock::now();
    Status ret = avAudioEncoderTest->StartAudioCodec();
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    EXPECT_EQ(Status::ERROR_INVALID_OPERATION, ret);
    EXPECT_LT(elapsed, 1000);
    DAudioAccessConfigManager::GetInstance().currentNetworkId_ = "";
    DAudioAccessConfigManager::GetInstance().SetSkipEncoderAuth(false);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, CancelPendingAuthorization_001, testing::ext::TestSize.Level1)
{
    auto &adapter = SoftbusChannelAdapter::GetInstance();
    adapter.pendingAuthRequests_.clear();
    adapter.authTimerCancelFlags_.clear();
    std::string reqId1 = "req_001";
    std::string reqId2 = "req_002";
    std::string networkId1 = "networkId_001";
    std::string networkId2 = "networkId_002";
    adapter.pendingAuthRequests_[reqId1] = networkId1;
    adapter.pendingAuthRequests_[reqId2] = networkId2;
    adapter.authTimerCancelFlags_[reqId1] = false;
    adapter.authTimerCancelFlags_[reqId2] = false;
    adapter.CancelPendingAuthorization(networkId1);
    EXPECT_EQ(adapter.pendingAuthRequests_.find(reqId1), adapter.pendingAuthRequests_.end());
    EXPECT_NE(adapter.pendingAuthRequests_.find(reqId2), adapter.pendingAuthRequests_.end());
    EXPECT_EQ(adapter.pendingAuthRequests_[reqId2], networkId2);
    EXPECT_TRUE(adapter.authTimerCancelFlags_[reqId1]);
    EXPECT_FALSE(adapter.authTimerCancelFlags_[reqId2]);
    adapter.pendingAuthRequests_.clear();
    adapter.authTimerCancelFlags_.clear();
}

HWTEST_F(AvTransportAudioEncoderFilterTest, CancelPendingAuthorization_002, testing::ext::TestSize.Level1)
{
    auto &adapter = SoftbusChannelAdapter::GetInstance();
    adapter.pendingAuthRequests_.clear();
    adapter.authTimerCancelFlags_.clear();
    std::string reqId = "req_003";
    std::string networkId = "networkId_003";
    adapter.pendingAuthRequests_[reqId] = networkId;
    adapter.authTimerCancelFlags_[reqId] = false;
    adapter.CancelPendingAuthorization("networkId_not_exist");
    EXPECT_NE(adapter.pendingAuthRequests_.find(reqId), adapter.pendingAuthRequests_.end());
    EXPECT_EQ(adapter.pendingAuthRequests_[reqId], networkId);
    EXPECT_FALSE(adapter.authTimerCancelFlags_[reqId]);
    adapter.pendingAuthRequests_.clear();
    adapter.authTimerCancelFlags_.clear();
}

HWTEST_F(AvTransportAudioEncoderFilterTest, HandleAuthorizationTimeout_001, testing::ext::TestSize.Level1)
{
    DAudioAccessConfigManager::GetInstance().ClearAccessConfig();
    DAudioAccessConfigManager::GetInstance().SetSkipEncoderAuth(true);
    auto &adapter = SoftbusChannelAdapter::GetInstance();
    adapter.pendingAuthRequests_.clear();
    std::string reqId = "req_timeout_001";
    std::string networkId = "networkId_timeout_001";
    adapter.pendingAuthRequests_[reqId] = networkId;
    adapter.HandleAuthorizationTimeout(reqId);
    EXPECT_NE(adapter.pendingAuthRequests_.find(reqId), adapter.pendingAuthRequests_.end());
    EXPECT_FALSE(DAudioAccessConfigManager::GetInstance().HasAuthorizationDecision(networkId));
    adapter.pendingAuthRequests_.clear();
    DAudioAccessConfigManager::GetInstance().SetSkipEncoderAuth(false);
}

HWTEST_F(AvTransportAudioEncoderFilterTest, HandleAuthorizationTimeout_002, testing::ext::TestSize.Level1)
{
    DAudioAccessConfigManager::GetInstance().ClearAccessConfig();
    DAudioAccessConfigManager::GetInstance().SetSkipEncoderAuth(false);
    auto &adapter = SoftbusChannelAdapter::GetInstance();
    adapter.pendingAuthRequests_.clear();
    std::string reqId = "req_timeout_002";
    std::string networkId = "networkId_timeout_002";
    adapter.pendingAuthRequests_[reqId] = networkId;
    adapter.HandleAuthorizationTimeout(reqId);
    EXPECT_EQ(adapter.pendingAuthRequests_.find(reqId), adapter.pendingAuthRequests_.end());
    EXPECT_FALSE(DAudioAccessConfigManager::GetInstance().IsAuthorizationGranted(networkId));
    adapter.pendingAuthRequests_.clear();
}

HWTEST_F(AvTransportAudioEncoderFilterTest, CancelPendingAuthorization_003, testing::ext::TestSize.Level1)
{
    auto &adapter = SoftbusChannelAdapter::GetInstance();
    adapter.pendingAuthRequests_.clear();
    adapter.authTimerCancelFlags_.clear();
    std::string reqId = "req_004";
    std::string networkId = "networkId_004";
    adapter.pendingAuthRequests_[reqId] = networkId;
    adapter.CancelPendingAuthorization(networkId);
    EXPECT_EQ(adapter.pendingAuthRequests_.find(reqId), adapter.pendingAuthRequests_.end());
    adapter.pendingAuthRequests_.clear();
    adapter.authTimerCancelFlags_.clear();
}

HWTEST_F(AvTransportAudioEncoderFilterTest, HandleAuthorizationTimeout_003, testing::ext::TestSize.Level1)
{
    DAudioAccessConfigManager::GetInstance().ClearAccessConfig();
    DAudioAccessConfigManager::GetInstance().SetSkipEncoderAuth(false);
    auto &adapter = SoftbusChannelAdapter::GetInstance();
    adapter.pendingAuthRequests_.clear();
    std::string reqId = "req_timeout_003";
    std::string networkId = "networkId_timeout_003";
    adapter.HandleAuthorizationTimeout(reqId);
    EXPECT_FALSE(DAudioAccessConfigManager::GetInstance().HasAuthorizationDecision(networkId));
    adapter.pendingAuthRequests_.clear();
}

HWTEST_F(AvTransportAudioEncoderFilterTest, HandleAuthorizationTimeout_004, testing::ext::TestSize.Level1)
{
    DAudioAccessConfigManager::GetInstance().ClearAccessConfig();
    DAudioAccessConfigManager::GetInstance().SetSkipEncoderAuth(false);
    auto &adapter = SoftbusChannelAdapter::GetInstance();
    adapter.pendingAuthRequests_.clear();
    std::string reqId = "req_timeout_004";
    std::string networkId = "networkId_timeout_004";
    adapter.pendingAuthRequests_[reqId] = networkId;
    DAudioAccessConfigManager::GetInstance().SetAuthorizationGranted(networkId, true);
    adapter.HandleAuthorizationTimeout(reqId);
    EXPECT_EQ(adapter.pendingAuthRequests_.find(reqId), adapter.pendingAuthRequests_.end());
    EXPECT_FALSE(DAudioAccessConfigManager::GetInstance().IsAuthorizationGranted(networkId));
    adapter.pendingAuthRequests_.clear();
}
} // namespace DistributedHardware
} // namespace OHOS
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

#include "versioninfoobj_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <fuzzer/FuzzedDataProvider.h>

#include "cJSON.h"

#include "constants.h"
#include "dh_utils_tool.h"
#include "distributed_hardware_errno.h"
#include "distributed_hardware_log.h"
#include "impl_utils.h"
#include "version_info.h"

namespace OHOS {
namespace DistributedHardware {
namespace {
    constexpr uint8_t FEATURE_CASE_COUNT = 4;
    enum FeatureArrayCase : uint8_t {
        FEATURE_CASE_NO_ARRAY = 0,
        FEATURE_CASE_SOURCE_ONLY = 1,
        FEATURE_CASE_SINK_ONLY = 2,
        FEATURE_CASE_BOTH_ARRAYS = 3,
    };
    constexpr uint8_t FEATURE_PARITY_DIVISOR = 2;
    constexpr int NON_STRING_ITEM_VALUE = 0;
    const std::string VALID_DEVICE_ID = "validDeviceId_123";
    const std::string TEST_SOURCE_FILTER = "filter_test";
    const std::string TEST_SINK_FEATURE = "feature_test";
    const std::string TEST_VERSION = "1.0";

    void AddFeatureArrayItems(cJSON *sourceFeatureFilters, cJSON *sinkSupportedFeatures)
    {
        cJSON_AddItemToArray(sourceFeatureFilters, cJSON_CreateString(TEST_SOURCE_FILTER.c_str()));
        // The non-string item covers the invalid item branch of FromJson.
        cJSON_AddItemToArray(sourceFeatureFilters, cJSON_CreateNumber(NON_STRING_ITEM_VALUE));
        cJSON_AddItemToArray(sinkSupportedFeatures, cJSON_CreateString(TEST_SINK_FEATURE.c_str()));
    }

    void AttachFeatureArraysByCase(cJSON *root, cJSON *sourceFeatureFilters, cJSON *sinkSupportedFeatures,
        uint8_t featureCase, bool &sourceAttached, bool &sinkAttached)
    {
        switch (featureCase) {
            case FEATURE_CASE_NO_ARRAY:
                // Neither feature arrays exist, cover the haveFeature false branch.
                break;
            case FEATURE_CASE_SOURCE_ONLY:
                // Only source feature filter array exists.
                cJSON_AddItemToObject(root, SOURCE_FEATURE_FILTER, sourceFeatureFilters);
                sourceAttached = true;
                break;
            case FEATURE_CASE_SINK_ONLY:
                // Only sink supported feature array exists.
                cJSON_AddItemToObject(root, SINK_SUPPORTED_FEATURE, sinkSupportedFeatures);
                sinkAttached = true;
                break;
            case FEATURE_CASE_BOTH_ARRAYS:
            default:
                // Both feature arrays exist, cover the string and non-string item branches.
                cJSON_AddItemToObject(root, SOURCE_FEATURE_FILTER, sourceFeatureFilters);
                sourceAttached = true;
                cJSON_AddItemToObject(root, SINK_SUPPORTED_FEATURE, sinkSupportedFeatures);
                sinkAttached = true;
                break;
        }
    }

    void DeleteUnattachedFeatureArrays(cJSON *sourceFeatureFilters, cJSON *sinkSupportedFeatures,
        bool sourceAttached, bool sinkAttached)
    {
        // Only the arrays not attached to root should be deleted here.
        if (!sourceAttached) {
            cJSON_Delete(sourceFeatureFilters);
        }
        if (!sinkAttached) {
            cJSON_Delete(sinkSupportedFeatures);
        }
    }

    void CoverJsonPointerNullBranches()
    {
        // Cover the json pointer nullptr branches.
        CompVersion nullCompVer;
        FromJson(nullptr, nullCompVer);
        ToJson(nullptr, nullCompVer);
        VersionInfo nullVersionInfo;
        FromJson(nullptr, nullVersionInfo);
        ToJson(nullptr, nullVersionInfo);
    }
}

void VersionInfoToJsonStringFuzzTest(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < sizeof(uint8_t))) {
        return;
    }

    FuzzedDataProvider fdp(data, size);
    uint8_t featureCase = fdp.ConsumeIntegral<uint8_t>() % FEATURE_CASE_COUNT;
    std::string deviceId = fdp.ConsumeRandomLengthString();
    std::string dhVersion = fdp.ConsumeRandomLengthString();
    std::string name = fdp.ConsumeRandomLengthString();
    std::string handlerVersion = fdp.ConsumeRandomLengthString();
    std::string sourceVersion = fdp.ConsumeRandomLengthString();
    std::string sinkVersion = fdp.ConsumeRandomLengthString();
    std::string feature = fdp.ConsumeRandomLengthString();

    VersionInfo versionInfo;
    versionInfo.deviceId = deviceId;
    versionInfo.dhVersion = dhVersion;
    CompVersion compVer = { .name = name, .dhType = DHType::CAMERA, .handlerVersion = handlerVersion,
        .sourceVersion = sourceVersion, .sinkVersion = sinkVersion, .haveFeature = true };
    if (featureCase % FEATURE_PARITY_DIVISOR == 0) {
        // Cover the haveFeature false branch of ToJson.
        compVer.haveFeature = false;
    } else {
        compVer.sourceFeatureFilters.push_back(feature);
        compVer.sinkSupportedFeatures.push_back(feature);
    }
    versionInfo.compVersions.insert(std::pair<DHType, CompVersion>(DHType::CAMERA, compVer));

    // Cover the ToJson branches with and without feature.
    std::string jsonStr = versionInfo.ToJsonString();
    VersionInfo parsedInfo;
    // Cover the FromJson success roundtrip branch.
    parsedInfo.FromJsonString(jsonStr);
    // Cover the length invalid and json parse failed branches.
    parsedInfo.FromJsonString(feature);
}

void CompVersionFromJsonFuzzTest(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < sizeof(uint8_t))) {
        return;
    }

    FuzzedDataProvider fdp(data, size);
    uint8_t featureCase = fdp.ConsumeIntegral<uint8_t>() % FEATURE_CASE_COUNT;
    std::string name = fdp.ConsumeRandomLengthString();
    std::string handlerVersion = fdp.ConsumeRandomLengthString();

    cJSON *root = cJSON_CreateObject();
    if (root == nullptr) {
        return;
    }
    cJSON_AddStringToObject(root, NAME, name.c_str());
    cJSON_AddNumberToObject(root, TYPE, static_cast<uint32_t>(DHType::CAMERA));
    cJSON_AddStringToObject(root, HANDLER, handlerVersion.c_str());
    cJSON_AddStringToObject(root, SOURCE_VER, TEST_VERSION.c_str());
    cJSON_AddStringToObject(root, SINK_VER, TEST_VERSION.c_str());
    cJSON *sourceFeatureFilters = cJSON_CreateArray();
    cJSON *sinkSupportedFeatures = cJSON_CreateArray();
    if (sourceFeatureFilters == nullptr || sinkSupportedFeatures == nullptr) {
        cJSON_Delete(sourceFeatureFilters);
        cJSON_Delete(sinkSupportedFeatures);
        cJSON_Delete(root);
        return;
    }
    AddFeatureArrayItems(sourceFeatureFilters, sinkSupportedFeatures);
    bool sourceAttached = false;
    bool sinkAttached = false;
    AttachFeatureArraysByCase(root, sourceFeatureFilters, sinkSupportedFeatures, featureCase, sourceAttached,
        sinkAttached);
    CompVersion compVer;
    FromJson(root, compVer);
    cJSON_Delete(root);
    DeleteUnattachedFeatureArrays(sourceFeatureFilters, sinkSupportedFeatures, sourceAttached, sinkAttached);

    CoverJsonPointerNullBranches();
}

void VersionInfoFromJsonFuzzTest(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < sizeof(uint32_t))) {
        return;
    }

    FuzzedDataProvider fdp(data, size);
    uint32_t dhTypeValue = fdp.ConsumeIntegral<uint32_t>();
    std::string deviceId = fdp.ConsumeRandomLengthString();
    std::string dhVersion = fdp.ConsumeRandomLengthString();

    cJSON *root = cJSON_CreateObject();
    if (root == nullptr) {
        return;
    }
    cJSON_AddStringToObject(root, DEV_ID, deviceId.c_str());
    cJSON_AddStringToObject(root, DH_VER, dhVersion.c_str());
    cJSON *compVers = cJSON_CreateArray();
    if (compVers == nullptr) {
        cJSON_Delete(root);
        return;
    }
    cJSON *compVerJson = cJSON_CreateObject();
    if (compVerJson == nullptr) {
        cJSON_Delete(compVers);
        cJSON_Delete(root);
        return;
    }
    // TYPE beyond MAX_DH covers the dhType invalid branch, otherwise covers the valid branch.
    cJSON_AddNumberToObject(compVerJson, TYPE, dhTypeValue);
    cJSON_AddItemToArray(compVers, compVerJson);
    cJSON_AddItemToObject(root, COMP_VER, compVers);

    VersionInfo versionInfo;
    FromJson(root, versionInfo);
    cJSON_Delete(root);

    // Cover the compVersions array missing branch.
    VersionInfo emptyVersionInfo;
    cJSON *noCompRoot = cJSON_CreateObject();
    if (noCompRoot == nullptr) {
        return;
    }
    cJSON_AddStringToObject(noCompRoot, DEV_ID, VALID_DEVICE_ID.c_str());
    FromJson(noCompRoot, emptyVersionInfo);
    cJSON_Delete(noCompRoot);
}
}
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    OHOS::DistributedHardware::VersionInfoToJsonStringFuzzTest(data, size);
    OHOS::DistributedHardware::CompVersionFromJsonFuzzTest(data, size);
    OHOS::DistributedHardware::VersionInfoFromJsonFuzzTest(data, size);
    return 0;
}

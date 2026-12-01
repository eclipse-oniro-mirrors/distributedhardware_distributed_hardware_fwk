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

#include "metacapabilityinfo_fuzzer.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

#include <fuzzer/FuzzedDataProvider.h>

#include "cJSON.h"

#include "capability_info.h"
#include "constants.h"
#include "dh_utils_tool.h"
#include "distributed_hardware_errno.h"
#include "distributed_hardware_log.h"
#include "meta_capability_info.h"
#include "version_info.h"

namespace OHOS {
namespace DistributedHardware {
namespace {
    constexpr uint8_t JSON_CASE_COUNT = 5;
    enum JsonCorruptCase : uint8_t {
        JSON_CASE_ALL_VALID = 0,
        JSON_CASE_DH_SUBTYPE_INVALID = 1,
        JSON_CASE_DEV_UDID_HASH_INVALID = 2,
        JSON_CASE_SINK_VER_INVALID = 3,
        JSON_CASE_COMP_VER_MISSING = 4,
    };
    const std::string VALID_UDID_HASH = "validUdidHash_123";
    const std::string TEST_DH_ID = "dhId_test_123";
    const std::string TEST_DEV_ID = "devId_test_123";
    const std::string TEST_DEV_NAME = "dev_name_test";
    const std::string TEST_DH_ATTRS = "attrs_test";
    const std::string TEST_DH_SUBTYPE = "subtype_test";
    const std::string TEST_COMP_NAME = "comp_test";
    const std::string TEST_VERSION = "1.0";
    const std::string DIFF_DH_ID = "dhIdDiff";
    const std::string DIFF_DEV_ID = "devIdDiff";
    const std::string DIFF_DEV_NAME = "devNameDiff";
    const std::string DIFF_DH_ATTRS = "attrsDiff";
    const std::string DIFF_DH_SUBTYPE = "subtypeDiff";
    const std::string DIFF_UDID_HASH = "udidHashDiff";
    const std::string DIFF_VERSION = "diffVersion";
    constexpr uint16_t TEST_DEV_TYPE = 1;
    constexpr int NON_STRING_FIELD_VALUE = 0;

    cJSON *BuildMetaCapInfoJsonRoot()
    {
        cJSON *root = cJSON_CreateObject();
        if (root == nullptr) {
            return nullptr;
        }
        cJSON_AddStringToObject(root, DH_ID, TEST_DH_ID.c_str());
        cJSON_AddStringToObject(root, DEV_ID, TEST_DEV_ID.c_str());
        cJSON_AddStringToObject(root, DEV_NAME, TEST_DEV_NAME.c_str());
        cJSON_AddNumberToObject(root, DEV_TYPE, TEST_DEV_TYPE);
        cJSON_AddNumberToObject(root, DH_TYPE, static_cast<uint32_t>(DHType::CAMERA));
        cJSON_AddStringToObject(root, DH_ATTRS, TEST_DH_ATTRS.c_str());
        cJSON_AddStringToObject(root, DH_SUBTYPE, TEST_DH_SUBTYPE.c_str());
        cJSON_AddStringToObject(root, DEV_UDID_HASH, VALID_UDID_HASH.c_str());
        cJSON_AddStringToObject(root, SINK_VER, TEST_VERSION.c_str());
        cJSON *compVersionJson = cJSON_CreateObject();
        if (compVersionJson == nullptr) {
            cJSON_Delete(root);
            return nullptr;
        }
        ToJson(compVersionJson, CompVersion { .name = TEST_COMP_NAME, .dhType = DHType::CAMERA,
            .handlerVersion = TEST_VERSION, .sourceVersion = TEST_VERSION, .sinkVersion = TEST_VERSION });
        cJSON_AddItemToObject(root, COMP_VER, compVersionJson);
        return root;
    }

    void CorruptMetaCapInfoJsonField(cJSON *root, uint8_t jsonCase)
    {
        switch (jsonCase) {
            case JSON_CASE_DH_SUBTYPE_INVALID:
                // DH_SUBTYPE is not string, cover the DH_SUBTYPE invalid branch.
                cJSON_DeleteItemFromObject(root, DH_SUBTYPE);
                cJSON_AddNumberToObject(root, DH_SUBTYPE, NON_STRING_FIELD_VALUE);
                break;
            case JSON_CASE_DEV_UDID_HASH_INVALID:
                // DEV_UDID_HASH is not string, cover the DEV_UDID_HASH invalid branch.
                cJSON_DeleteItemFromObject(root, DEV_UDID_HASH);
                cJSON_AddNumberToObject(root, DEV_UDID_HASH, NON_STRING_FIELD_VALUE);
                break;
            case JSON_CASE_SINK_VER_INVALID:
                // SINK_VER is not string, cover the SINK_VER invalid branch.
                cJSON_DeleteItemFromObject(root, SINK_VER);
                cJSON_AddNumberToObject(root, SINK_VER, NON_STRING_FIELD_VALUE);
                break;
            case JSON_CASE_COMP_VER_MISSING:
                // COMP_VER is missing, cover the CompVersion invalid branch.
                cJSON_DeleteItemFromObject(root, COMP_VER);
                break;
            case JSON_CASE_ALL_VALID:
            default:
                break;
        }
    }
}

void MetaCapabilityInfoFromJsonStringFuzzTest(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < sizeof(uint8_t))) {
        return;
    }

    FuzzedDataProvider fdp(data, size);
    uint8_t jsonCase = fdp.ConsumeIntegral<uint8_t>() % JSON_CASE_COUNT;
    std::string jsonStr = fdp.ConsumeRandomLengthString();

    MetaCapabilityInfo metaCapInfo;
    // Cover the length invalid and json parse failed branches.
    metaCapInfo.FromJsonString(jsonStr);

    cJSON *root = BuildMetaCapInfoJsonRoot();
    if (root == nullptr) {
        return;
    }
    CorruptMetaCapInfoJsonField(root, jsonCase);
    char *cjson = cJSON_PrintUnformatted(root);
    if (cjson != nullptr) {
        std::string craftedJson(cjson);
        cJSON_free(cjson);
        // Cover all the field valid or invalid branches of FromJson and FromJsonContinue.
        metaCapInfo.FromJsonString(craftedJson);
    }
    cJSON_Delete(root);
}

void MetaCapabilityInfoToJsonStringFuzzTest(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < sizeof(uint16_t) + sizeof(uint32_t))) {
        return;
    }

    FuzzedDataProvider fdp(data, size);
    uint16_t deviceType = fdp.ConsumeIntegral<uint16_t>();
    DHType dhType = static_cast<DHType>(fdp.ConsumeIntegral<uint32_t>());
    std::string dhId = fdp.ConsumeRandomLengthString();
    std::string deviceId = fdp.ConsumeRandomLengthString();
    std::string deviceName = fdp.ConsumeRandomLengthString();
    std::string dhAttrs = fdp.ConsumeRandomLengthString();
    std::string dhSubtype = fdp.ConsumeRandomLengthString();
    std::string udidHash = fdp.ConsumeRandomLengthString();
    std::string sinkVersion = fdp.ConsumeRandomLengthString();

    std::shared_ptr<MetaCapabilityInfo> metaCapInfo = std::make_shared<MetaCapabilityInfo>(dhId, deviceId,
        deviceName, deviceType, dhType, dhAttrs, dhSubtype, udidHash,
        CompVersion { .sinkVersion = sinkVersion });
    std::string jsonStr = metaCapInfo->ToJsonString();

    MetaCapabilityInfo parsedInfo;
    // Cover the FromJson success roundtrip branch.
    parsedInfo.FromJsonString(jsonStr);
}

void MetaCapabilityInfoCompareFuzzTest(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size < sizeof(uint16_t) + sizeof(uint32_t))) {
        return;
    }

    FuzzedDataProvider fdp(data, size);
    uint16_t deviceType = fdp.ConsumeIntegral<uint16_t>();
    DHType dhType = static_cast<DHType>(fdp.ConsumeIntegral<uint32_t>());
    std::string dhId = fdp.ConsumeRandomLengthString();
    std::string deviceId = fdp.ConsumeRandomLengthString();
    std::string deviceName = fdp.ConsumeRandomLengthString();
    std::string dhAttrs = fdp.ConsumeRandomLengthString();
    std::string dhSubtype = fdp.ConsumeRandomLengthString();
    std::string udidHash = fdp.ConsumeRandomLengthString();
    std::string sinkVersion = fdp.ConsumeRandomLengthString();

    std::shared_ptr<MetaCapabilityInfo> metaCapInfo = std::make_shared<MetaCapabilityInfo>(dhId, deviceId,
        deviceName, deviceType, dhType, dhAttrs, dhSubtype, udidHash,
        CompVersion { .sinkVersion = sinkVersion });
    std::shared_ptr<MetaCapabilityInfo> sameInfo = std::make_shared<MetaCapabilityInfo>(dhId, deviceId,
        deviceName, deviceType, dhType, dhAttrs, dhSubtype, udidHash,
        CompVersion { .sinkVersion = sinkVersion });
    // Cover the all fields equal branch.
    metaCapInfo->Compare(*sameInfo);

    // Cover the fields not equal branches.
    std::shared_ptr<MetaCapabilityInfo> diffInfo = std::make_shared<MetaCapabilityInfo>(DIFF_DH_ID, DIFF_DEV_ID,
        DIFF_DEV_NAME, deviceType + 1, DHType::UNKNOWN, DIFF_DH_ATTRS, DIFF_DH_SUBTYPE, DIFF_UDID_HASH,
        CompVersion { .sinkVersion = DIFF_VERSION });
    metaCapInfo->Compare(*diffInfo);
}

void MetaCapabilityInfoKeyFuzzTest(const uint8_t* data, size_t size)
{
    if ((data == nullptr) || (size == 0)) {
        return;
    }

    FuzzedDataProvider fdp(data, size);
    std::string dhId = fdp.ConsumeRandomLengthString();
    std::string deviceId = fdp.ConsumeRandomLengthString();
    std::string udidHash = fdp.ConsumeRandomLengthString();
    std::string sinkVersion = fdp.ConsumeRandomLengthString();

    std::shared_ptr<MetaCapabilityInfo> metaCapInfo = std::make_shared<MetaCapabilityInfo>(dhId, deviceId,
        TEST_DEV_NAME, TEST_DEV_TYPE, DHType::CAMERA, TEST_DH_ATTRS, TEST_DH_SUBTYPE, udidHash,
        CompVersion { .sinkVersion = sinkVersion });
    // Cover the GetKey and GetAnonymousKey branches.
    metaCapInfo->GetKey();
    metaCapInfo->GetAnonymousKey();

    // Cover the setter and getter branches.
    std::string newUdidHash = fdp.ConsumeRandomLengthString();
    std::string newSinkVersion = fdp.ConsumeRandomLengthString();
    metaCapInfo->SetUdidHash(newUdidHash);
    metaCapInfo->GetUdidHash();
    metaCapInfo->SetSinkVersion(newSinkVersion);
    metaCapInfo->GetSinkVersion();
    CompVersion compVersion = { .name = TEST_COMP_NAME, .dhType = DHType::CAMERA, .handlerVersion = TEST_VERSION,
        .sourceVersion = TEST_VERSION, .sinkVersion = TEST_VERSION };
    metaCapInfo->SetCompVersion(compVersion);
    metaCapInfo->GetCompVersion();
}
}
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Run your code on data */
    OHOS::DistributedHardware::MetaCapabilityInfoFromJsonStringFuzzTest(data, size);
    OHOS::DistributedHardware::MetaCapabilityInfoToJsonStringFuzzTest(data, size);
    OHOS::DistributedHardware::MetaCapabilityInfoCompareFuzzTest(data, size);
    OHOS::DistributedHardware::MetaCapabilityInfoKeyFuzzTest(data, size);
    return 0;
}

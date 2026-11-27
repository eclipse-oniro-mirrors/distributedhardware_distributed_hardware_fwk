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
    const std::string VALID_UDID_HASH = "validUdidHash_123";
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

    cJSON *root = cJSON_CreateObject();
    if (root == nullptr) {
        return;
    }
    cJSON_AddStringToObject(root, DH_ID, "dhId_test_123");
    cJSON_AddStringToObject(root, DEV_ID, "devId_test_123");
    cJSON_AddStringToObject(root, DEV_NAME, "dev_name_test");
    cJSON_AddNumberToObject(root, DEV_TYPE, 1);
    cJSON_AddNumberToObject(root, DH_TYPE, 1);
    cJSON_AddStringToObject(root, DH_ATTRS, "attrs_test");
    cJSON_AddStringToObject(root, DH_SUBTYPE, "subtype_test");
    cJSON_AddStringToObject(root, DEV_UDID_HASH, VALID_UDID_HASH.c_str());
    cJSON_AddStringToObject(root, SINK_VER, "1.0");
    cJSON *compVersionJson = cJSON_CreateObject();
    if (compVersionJson == nullptr) {
        cJSON_Delete(root);
        return;
    }
    ToJson(compVersionJson, CompVersion { .name = "comp_test", .dhType = DHType::CAMERA,
        .handlerVersion = "1.0", .sourceVersion = "1.0", .sinkVersion = "1.0" });
    cJSON_AddItemToObject(root, COMP_VER, compVersionJson);
    switch (jsonCase) {
        case 1:
            // DH_SUBTYPE is not string, cover the DH_SUBTYPE invalid branch.
            cJSON_DeleteItemFromObject(root, DH_SUBTYPE);
            cJSON_AddNumberToObject(root, DH_SUBTYPE, 0);
            break;
        case 2:
            // DEV_UDID_HASH is not string, cover the DEV_UDID_HASH invalid branch.
            cJSON_DeleteItemFromObject(root, DEV_UDID_HASH);
            cJSON_AddNumberToObject(root, DEV_UDID_HASH, 0);
            break;
        case 3:
            // SINK_VER is not string, cover the SINK_VER invalid branch.
            cJSON_DeleteItemFromObject(root, SINK_VER);
            cJSON_AddNumberToObject(root, SINK_VER, 0);
            break;
        case 4:
            // COMP_VER is missing, cover the CompVersion invalid branch.
            cJSON_DeleteItemFromObject(root, COMP_VER);
            break;
        default:
            break;
    }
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
    std::shared_ptr<MetaCapabilityInfo> diffInfo = std::make_shared<MetaCapabilityInfo>("dhIdDiff", "devIdDiff",
        "devNameDiff", deviceType + 1, DHType::UNKNOWN, "attrsDiff", "subtypeDiff", "udidHashDiff",
        CompVersion { .sinkVersion = "diffVersion" });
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
        "devName_test", static_cast<uint16_t>(1), DHType::CAMERA, "attrs_test", "subtype_test", udidHash,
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
    CompVersion compVersion = { .name = "comp_test", .dhType = DHType::CAMERA, .handlerVersion = "1.0",
        .sourceVersion = "1.0", .sinkVersion = "1.0" };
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

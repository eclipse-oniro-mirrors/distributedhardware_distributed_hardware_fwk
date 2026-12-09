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

#include "distributed_hardware_log.h"
#include <string>

namespace OHOS {
namespace DistributedHardware {
namespace {
    constexpr size_t MAX_ID_LENGTH = 1024;
    constexpr size_t ANONYMOUS_KEEP_CHARS = 2;
}
bool IsIdLengthValid(const std::string &inputID)
{
    if (inputID.empty() || inputID.length() > MAX_ID_LENGTH) {
        return false;
    }
    return true;
}

std::string GetAnonyString(const std::string &value)
{
    if (value.empty() || value.length() <= ANONYMOUS_KEEP_CHARS) {
        return "**";
    }
    return value.substr(0, ANONYMOUS_KEEP_CHARS) + "**" + value.substr(value.length() - ANONYMOUS_KEEP_CHARS);
}
} // namespace DistributedHardware
} // namespace OHOS

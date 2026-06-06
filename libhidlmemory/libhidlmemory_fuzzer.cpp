/*
 * Copyright (C) 2026 The Android Open Source Project
 *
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

#include <android/hidl/memory/1.0/IMemory.h>
#include <fuzzer/FuzzedDataProvider.h>
#include <hidl/HidlSupport.h>
#include <hidlmemory/mapping.h>
#include <utils/StrongPointer.h>

using android::sp;
using android::hardware::hidl_memory;
using android::hardware::mapMemory;
using android::hidl::memory::V1_0::IMemory;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    FuzzedDataProvider fdp(data, size);

    // Fuzz the memory name
    std::string name = fdp.ConsumeRandomLengthString(20);

    // Fuzz the memory size - include edge cases like 0 and extremely large values
    uint64_t memSize = fdp.ConsumeIntegral<uint64_t>();

    // Fuzz the native handle
    native_handle_t* handle = nullptr;
    if (fdp.ConsumeBool()) {
        int numFds = fdp.ConsumeIntegralInRange<int>(0, 10);
        int numInts = fdp.ConsumeIntegralInRange<int>(0, 10);
        handle = native_handle_create(numFds, numInts);
        if (handle) {
            for (int i = 0; i < numFds; ++i) {
                // We use -1 for FDs to avoid accidental operations on real FDs
                handle->data[i] = -1;
            }
            for (int i = 0; i < numInts; ++i) {
                handle->data[numFds + i] = fdp.ConsumeIntegral<int>();
            }
        }
    }

    // Construct hidl_memory and attempt to map it
    hidl_memory mem(name, handle, memSize);
    sp<IMemory> mapped = mapMemory(mem);

    // Cleanup handle if created
    if (handle) {
        native_handle_delete(handle);
    }

    return 0;
}

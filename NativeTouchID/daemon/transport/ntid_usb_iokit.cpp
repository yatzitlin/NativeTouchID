//
// ntid_usb_iokit.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_usb_iokit.hpp"

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/usb/USB.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "../core/ntid_cf_util.hpp"

static void setError(std::string *out, const char *fmt, IOReturn kr) {
    if (!out)
        return;
    char buf[160];
    snprintf(buf, sizeof(buf), fmt, static_cast<unsigned int>(kr));
    *out = buf;
}

static uint32_t readRegistryUInt32(io_service_t service, CFStringRef key) {
    CFRef<CFTypeRef> prop(IORegistryEntryCreateCFProperty(service, key, kCFAllocatorDefault, 0));
    int64_t val = 0;
    return cfGetInt64(prop.get(), val) ? static_cast<uint32_t>(val) : 0U;
}

static std::string readRegistryString(io_service_t service, CFStringRef key) {
    CFRef<CFTypeRef> prop(IORegistryEntryCreateCFProperty(service, key, kCFAllocatorDefault, 0));
    std::string out;
    (void)cfGetString(prop.get(), out);
    return out;
}

template <typename Iface>
static bool queryUSBPlugIn(
    io_service_t service, CFUUIDRef plugInType, CFUUIDRef ifaceID, Iface ***out, IOReturn *krOut = nullptr) {
    IOCFPlugInInterface **plugIn = nullptr;
    SInt32 score = 0;
    kern_return_t kr = IOCreatePlugInInterfaceForService(service, plugInType, kIOCFPlugInInterfaceID, &plugIn, &score);
    if (krOut)
        *krOut = kr;
    if (kr != KERN_SUCCESS || !plugIn)
        return false;

    HRESULT hr = (*plugIn)->QueryInterface(plugIn, CFUUIDGetUUIDBytes(ifaceID), reinterpret_cast<LPVOID *>(out));
    (*plugIn)->Release(plugIn);
    return hr == S_OK && *out != nullptr;
}

NTIDUSBDevice::~NTIDUSBDevice() { close(); }

std::vector<NTIDUSBDeviceInfo> NTIDUSBDevice::enumerateDevices(uint16_t vendorFilter, uint16_t productFilter) {
    std::vector<NTIDUSBDeviceInfo> results;
    CFRef<CFMutableDictionaryRef> matching(IOServiceMatching(kIOUSBDeviceClassName));
    if (!matching)
        return results;

    if (vendorFilter != 0) {
        (void)cfDictSetInt32(matching.get(), CFSTR(kUSBVendorID), vendorFilter);
        if (productFilter != 0)
            (void)cfDictSetInt32(matching.get(), CFSTR(kUSBProductID), productFilter);
        else
            CFDictionarySetValue(matching.get(), CFSTR(kUSBProductID), CFSTR("*"));
    } else if (productFilter != 0) {
        CFDictionarySetValue(matching.get(), CFSTR(kUSBVendorID), CFSTR("*"));
        (void)cfDictSetInt32(matching.get(), CFSTR(kUSBProductID), productFilter);
    }

    io_iterator_t iter = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceGetMatchingServices(kIOMainPortDefault, matching.release(), &iter);
    if (kr != KERN_SUCCESS || iter == IO_OBJECT_NULL)
        return results;

    io_service_t svc = IO_OBJECT_NULL;
    while ((svc = IOIteratorNext(iter)) != IO_OBJECT_NULL) {
        NTIDUSBDeviceInfo info {};
        info.vendorID = static_cast<uint16_t>(readRegistryUInt32(svc, CFSTR(kUSBVendorID)));
        info.productID = static_cast<uint16_t>(readRegistryUInt32(svc, CFSTR(kUSBProductID)));
        info.locationID = readRegistryUInt32(svc, CFSTR(kUSBDevicePropertyLocationID));
        info.productName = readRegistryString(svc, CFSTR(kUSBProductString));
        results.push_back(info);
        IOObjectRelease(svc);
    }
    IOObjectRelease(iter);
    return results;
}

bool NTIDUSBDevice::open(uint16_t vendorID,
                         uint16_t productID,
                         uint8_t interfaceNumber,
                         uint8_t bulkOutAddr,
                         uint8_t bulkInAddr,
                         std::string *errorOut,
                         uint8_t bulkInAltAddr) {
    return openWithEndpoints(
        vendorID, productID, interfaceNumber, bulkOutAddr, bulkInAddr, bulkInAltAddr, 0, false, errorOut);
}

bool NTIDUSBDevice::openWithEndpoints(uint16_t vendorID,
                                      uint16_t productID,
                                      uint8_t interfaceNumber,
                                      uint8_t bulkOutAddr,
                                      uint8_t bulkInAddr,
                                      uint8_t bulkInAltAddr,
                                      uint8_t intInAddr,
                                      bool resetBeforeOpen,
                                      std::string *errorOut) {
    close();

    CFRef<CFMutableDictionaryRef> matching(IOServiceMatching(kIOUSBDeviceClassName));
    if (!matching) {
        if (errorOut)
            *errorOut = "IOServiceMatching(IOUSBDevice) failed";
        return false;
    }
    if (!cfDictSetInt32(matching.get(), CFSTR(kUSBVendorID), vendorID) ||
        !cfDictSetInt32(matching.get(), CFSTR(kUSBProductID), productID))
        return false;

    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, matching.release());
    if (svc == IO_OBJECT_NULL) {
        if (errorOut)
            *errorOut = "USB device not found";
        return false;
    }

    locationID_ = readRegistryUInt32(svc, CFSTR(kUSBDevicePropertyLocationID));

    IOReturn plugKr = kIOReturnSuccess;
    bool queried = queryUSBPlugIn(svc, kIOUSBDeviceUserClientTypeID, kIOUSBDeviceInterfaceID300, &dev_, &plugKr);
    IOObjectRelease(svc);
    if (!queried) {
        if (plugKr != KERN_SUCCESS)
            setError(errorOut, "IOCreatePlugInInterfaceForService(device) failed (0x%x)", plugKr);
        else if (errorOut)
            *errorOut = "QueryInterface(IOUSBDeviceInterface300) failed";
        return false;
    }

    IOReturn kr = (*dev_)->USBDeviceOpenSeize(dev_);
    if (kr != kIOReturnSuccess)
        kr = (*dev_)->USBDeviceOpen(dev_);
    if (kr != kIOReturnSuccess) {
        setError(errorOut, "USBDeviceOpen failed (0x%x)", kr);
        close();
        return false;
    }

    if (resetBeforeOpen) {
        (void)(*dev_)->ResetDevice(dev_);
        usleep(500000U);
    }

    if (!bindInterfacePipes(interfaceNumber, bulkOutAddr, bulkInAddr, bulkInAltAddr, intInAddr, 1, errorOut)) {
        // macOS does not spawn IOUSBHostInterface nodes for vendor-specific devices until
        // SetConfiguration is called, even when device already reports config 1.
        UInt8 numConfigs = 0;
        bool configured = false;
        if ((*dev_)->GetNumberOfConfigurations(dev_, &numConfigs) == kIOReturnSuccess && numConfigs > 0) {
            IOUSBConfigurationDescriptorPtr cfgDesc = nullptr;
            if ((*dev_)->GetConfigurationDescriptorPtr(dev_, 0, &cfgDesc) == kIOReturnSuccess && cfgDesc) {
                if ((*dev_)->SetConfiguration(dev_, cfgDesc->bConfigurationValue) == kIOReturnSuccess)
                    configured = true;
            }
        }
        if (!configured ||
            !bindInterfacePipes(interfaceNumber, bulkOutAddr, bulkInAddr, bulkInAltAddr, intInAddr, 10, errorOut)) {
            close();
            return false;
        }
    }

    if (resetBeforeOpen)
        (void)clearStalls();

    vendorID_ = vendorID;
    productID_ = productID;
    return true;
}

bool NTIDUSBDevice::bindInterfacePipes(uint8_t interfaceNumber,
                                       uint8_t bulkOutAddr,
                                       uint8_t bulkInAddr,
                                       uint8_t bulkInAltAddr,
                                       uint8_t intInAddr,
                                       int maxAttempts,
                                       std::string *errorOut) {
    IOUSBFindInterfaceRequest req {};
    req.bInterfaceClass = kIOUSBFindInterfaceDontCare;
    req.bInterfaceSubClass = kIOUSBFindInterfaceDontCare;
    req.bInterfaceProtocol = kIOUSBFindInterfaceDontCare;
    req.bAlternateSetting = kIOUSBFindInterfaceDontCare;

    const int attempts = maxAttempts > 0 ? maxAttempts : 1;
    constexpr useconds_t kInterfaceRetryDelayUs = 100000U;
    bool found = false;
    IOReturn kr = kIOReturnSuccess;
    for (int attempt = 0; attempt < attempts && !found; attempt++) {
        io_iterator_t iter = IO_OBJECT_NULL;
        kr = (*dev_)->CreateInterfaceIterator(dev_, &req, &iter);
        if (kr != kIOReturnSuccess || iter == IO_OBJECT_NULL) {
            setError(errorOut, "CreateInterfaceIterator failed (0x%x)", kr);
            return false;
        }

        io_service_t ifSvc = IO_OBJECT_NULL;
        while ((ifSvc = IOIteratorNext(iter)) != IO_OBJECT_NULL) {
            IOUSBInterfaceInterface300 **cand = nullptr;
            bool ok = queryUSBPlugIn(ifSvc, kIOUSBInterfaceUserClientTypeID, kIOUSBInterfaceInterfaceID300, &cand);
            IOObjectRelease(ifSvc);
            if (!ok)
                continue;

            UInt8 ifNum = 0;
            if ((*cand)->GetInterfaceNumber(cand, &ifNum) == kIOReturnSuccess && ifNum == interfaceNumber) {
                iface_ = cand;
                found = true;
                break;
            }
            (*cand)->Release(cand);
        }
        IOObjectRelease(iter);
        if (!found && attempt + 1 < attempts)
            usleep(kInterfaceRetryDelayUs);
    }

    if (!found || !iface_) {
        if (errorOut)
            *errorOut = "Requested USB interface not found";
        return false;
    }

    kr = (*iface_)->USBInterfaceOpenSeize(iface_);
    if (kr != kIOReturnSuccess)
        kr = (*iface_)->USBInterfaceOpen(iface_);
    if (kr != kIOReturnSuccess) {
        setError(errorOut, "USBInterfaceOpen failed (0x%x)", kr);
        return false;
    }

    UInt8 numEndpoints = 0;
    kr = (*iface_)->GetNumEndpoints(iface_, &numEndpoints);
    if (kr != kIOReturnSuccess) {
        setError(errorOut, "GetNumEndpoints failed (0x%x)", kr);
        return false;
    }

    outPipeRef_ = 0;
    inPipeRef_ = 0;
    inAltPipeRef_ = 0;
    intInPipeRef_ = 0;
    const uint8_t wantOutNum = bulkOutAddr & 0x0FU;
    const uint8_t wantInNum = bulkInAddr & 0x0FU;
    const uint8_t wantAltInNum = bulkInAltAddr & 0x0FU;
    const uint8_t wantIntInNum = intInAddr & 0x0FU;

    for (UInt8 pipeRef = 1; pipeRef <= numEndpoints; pipeRef++) {
        UInt8 direction = 0;
        UInt8 number = 0;
        UInt8 transferType = 0;
        UInt16 maxPacketSize = 0;
        UInt8 interval = 0;
        kr = (*iface_)->GetPipeProperties(
            iface_, pipeRef, &direction, &number, &transferType, &maxPacketSize, &interval);
        if (kr != kIOReturnSuccess)
            continue;
        if (transferType == kUSBInterrupt && intInAddr != 0 && direction == kUSBIn && number == wantIntInNum) {
            intInPipeRef_ = pipeRef;
            maxPacketIntIn_ = maxPacketSize > 0 ? maxPacketSize : 64;
        } else if (direction == kUSBOut && number == wantOutNum) {
            outPipeRef_ = pipeRef;
            maxPacketOut_ = maxPacketSize > 0 ? maxPacketSize : 64;
        } else if (direction == kUSBIn && number == wantInNum) {
            inPipeRef_ = pipeRef;
            maxPacketIn_ = maxPacketSize > 0 ? maxPacketSize : 64;
        } else if (bulkInAltAddr != 0 && direction == kUSBIn && number == wantAltInNum) {
            inAltPipeRef_ = pipeRef;
            maxPacketInAlt_ = maxPacketSize > 0 ? maxPacketSize : 64;
        }
    }

    if (outPipeRef_ == 0 || inPipeRef_ == 0 || (bulkInAltAddr != 0 && inAltPipeRef_ == 0)) {
        if (errorOut)
            *errorOut = "Required bulk IN/OUT endpoints not found on USB interface";
        return false;
    }
    if (intInAddr != 0 && intInPipeRef_ == 0) {
        if (errorOut)
            *errorOut = "Requested interrupt IN endpoint not found on USB interface";
        return false;
    }

    return true;
}

bool NTIDUSBDevice::resetDevice(std::string *errorOut) {
    if (!dev_) {
        if (errorOut)
            *errorOut = "USB device is not open";
        return false;
    }
    IOReturn kr = (*dev_)->ResetDevice(dev_);
    if (kr != kIOReturnSuccess) {
        setError(errorOut, "ResetDevice failed (0x%x)", kr);
        return false;
    }
    return true;
}

bool NTIDUSBDevice::reEnumerateDevice(std::string *errorOut) {
    if (!dev_) {
        if (errorOut)
            *errorOut = "USB device is not open";
        return false;
    }
    // Release the interface first so IOUSBHostFamily can tear down and re-create
    // the device cleanly (as if physically unplugged and replugged).
    if (iface_) {
        abortTransfers();
        (*iface_)->USBInterfaceClose(iface_);
        (*iface_)->Release(iface_);
        iface_ = nullptr;
    }
    outPipeRef_ = 0;
    inPipeRef_ = 0;
    inAltPipeRef_ = 0;
    intInPipeRef_ = 0;

    IOReturn kr = (*dev_)->USBDeviceReEnumerate(dev_, 0);
    if (kr != kIOReturnSuccess) {
        setError(errorOut, "USBDeviceReEnumerate failed (0x%x)", kr);
        return false;
    }
    return true;
}

void NTIDUSBDevice::close() {
    if (asyncSource_) {
        CFRelease(asyncSource_);
        asyncSource_ = nullptr;
    }
    if (iface_) {
        abortTransfers();
        (*iface_)->USBInterfaceClose(iface_);
        (*iface_)->Release(iface_);
        iface_ = nullptr;
    }
    if (dev_) {
        (*dev_)->USBDeviceClose(dev_);
        (*dev_)->Release(dev_);
        dev_ = nullptr;
    }
    outPipeRef_ = 0;
    inPipeRef_ = 0;
    inAltPipeRef_ = 0;
    intInPipeRef_ = 0;
    vendorID_ = 0;
    productID_ = 0;
    locationID_ = 0;
}

bool NTIDUSBDevice::bulkWrite(const uint8_t *data, size_t length, uint32_t timeoutMs, std::string *errorOut) {
    if (!iface_ || outPipeRef_ == 0) {
        if (errorOut)
            *errorOut = "USB device is not open";
        return false;
    }
    if (!data || length == 0)
        return true;

    IOReturn kr = (*iface_)->WritePipeTO(
        iface_, outPipeRef_, const_cast<uint8_t *>(data), static_cast<UInt32>(length), timeoutMs, timeoutMs);
    if (kr != kIOReturnSuccess) {
        setError(errorOut, "WritePipeTO failed (0x%x)", kr);
        return false;
    }
    return true;
}

bool NTIDUSBDevice::readFromPipe(uint8_t pipeRef,
                                 uint8_t *buffer,
                                 size_t capacity,
                                 size_t &bytesRead,
                                 uint32_t timeoutMs,
                                 bool *timedOut,
                                 std::string *errorOut) {
    bytesRead = 0;
    if (timedOut)
        *timedOut = false;
    if (!iface_ || pipeRef == 0) {
        if (errorOut)
            *errorOut = "USB endpoint is not open";
        return false;
    }
    if (!buffer || capacity == 0)
        return false;

    UInt32 size = static_cast<UInt32>(capacity);
    IOReturn kr = (*iface_)->ReadPipeTO(iface_, pipeRef, buffer, &size, timeoutMs, timeoutMs);
    if (kr == kIOUSBTransactionTimeout) {
        if (timedOut)
            *timedOut = true;
        return false;
    }
    if (kr != kIOReturnSuccess) {
        setError(errorOut, "ReadPipeTO failed (0x%x)", kr);
        return false;
    }
    bytesRead = size;
    return true;
}

bool NTIDUSBDevice::bulkRead(
    uint8_t *buffer, size_t capacity, size_t &bytesRead, uint32_t timeoutMs, bool *timedOut, std::string *errorOut) {
    return readFromPipe(inPipeRef_, buffer, capacity, bytesRead, timeoutMs, timedOut, errorOut);
}

bool NTIDUSBDevice::bulkReadAlt(
    uint8_t *buffer, size_t capacity, size_t &bytesRead, uint32_t timeoutMs, bool *timedOut, std::string *errorOut) {
    return readFromPipe(inAltPipeRef_, buffer, capacity, bytesRead, timeoutMs, timedOut, errorOut);
}

namespace {
struct AsyncReadContext {
    bool completed {false};
    IOReturn result {kIOReturnError};
    size_t bytesRead {0};
};

void asyncReadCallback(void *refcon, IOReturn result, void *arg0) {
    auto *ctx = static_cast<AsyncReadContext *>(refcon);
    if (!ctx)
        return;
    ctx->result = result;
    ctx->bytesRead = static_cast<size_t>(reinterpret_cast<uintptr_t>(arg0));
    ctx->completed = true;
    CFRunLoopStop(CFRunLoopGetCurrent());
}
} // namespace

bool NTIDUSBDevice::interruptRead(
    uint8_t *buffer, size_t capacity, size_t &bytesRead, uint32_t timeoutMs, bool *timedOut, std::string *errorOut) {
    bytesRead = 0;
    if (timedOut)
        *timedOut = false;
    if (!iface_ || intInPipeRef_ == 0) {
        if (errorOut)
            *errorOut = "USB interrupt pipe is not open";
        return false;
    }
    if (!buffer || capacity == 0)
        return false;

    if (!asyncSource_) {
        IOReturn srcKr = (*iface_)->CreateInterfaceAsyncEventSource(iface_, &asyncSource_);
        if (srcKr != kIOReturnSuccess || !asyncSource_) {
            setError(errorOut, "CreateInterfaceAsyncEventSource failed (0x%x)", srcKr);
            return false;
        }
    }

    CFRunLoopRef rl = CFRunLoopGetCurrent();
    CFRunLoopAddSource(rl, asyncSource_, kCFRunLoopDefaultMode);

    AsyncReadContext ctx {};
    IOReturn kr = (*iface_)->ReadPipeAsync(
        iface_, intInPipeRef_, buffer, static_cast<UInt32>(capacity), asyncReadCallback, &ctx);
    if (kr != kIOReturnSuccess) {
        CFRunLoopRemoveSource(rl, asyncSource_, kCFRunLoopDefaultMode);
        setError(errorOut, "ReadPipeAsync failed (0x%x)", kr);
        return false;
    }

    const CFTimeInterval timeoutSec = static_cast<CFTimeInterval>(timeoutMs) / 1000.0;
    CFRunLoopRunInMode(kCFRunLoopDefaultMode, timeoutSec > 0.0 ? timeoutSec : 0.001, false);

    if (!ctx.completed) {
        (void)(*iface_)->AbortPipe(iface_, intInPipeRef_);
        // Drain the aborted callback so ctx is never touched after returning.
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.05, false);
        CFRunLoopRemoveSource(rl, asyncSource_, kCFRunLoopDefaultMode);
        if (timedOut)
            *timedOut = true;
        return false;
    }

    CFRunLoopRemoveSource(rl, asyncSource_, kCFRunLoopDefaultMode);

    if (ctx.result == kIOReturnAborted) {
        if (timedOut)
            *timedOut = true;
        return false;
    }
    if (ctx.result != kIOReturnSuccess) {
        setError(errorOut, "ReadPipeAsync completion failed (0x%x)", ctx.result);
        return false;
    }

    bytesRead = ctx.bytesRead;
    return true;
}

void NTIDUSBDevice::abortTransfers() {
    if (!iface_)
        return;
    if (inPipeRef_ != 0)
        (void)(*iface_)->AbortPipe(iface_, inPipeRef_);
    if (inAltPipeRef_ != 0)
        (void)(*iface_)->AbortPipe(iface_, inAltPipeRef_);
    if (intInPipeRef_ != 0)
        (void)(*iface_)->AbortPipe(iface_, intInPipeRef_);
    if (outPipeRef_ != 0)
        (void)(*iface_)->AbortPipe(iface_, outPipeRef_);
}

void NTIDUSBDevice::abortAltIn() {
    if (iface_ && inAltPipeRef_ != 0)
        (void)(*iface_)->AbortPipe(iface_, inAltPipeRef_);
}

bool NTIDUSBDevice::clearStalls() {
    if (!iface_)
        return false;
    IOReturn r1 = inPipeRef_ ? (*iface_)->ClearPipeStallBothEnds(iface_, inPipeRef_) : kIOReturnSuccess;
    IOReturn r2 = inAltPipeRef_ ? (*iface_)->ClearPipeStallBothEnds(iface_, inAltPipeRef_) : kIOReturnSuccess;
    IOReturn r3 = intInPipeRef_ ? (*iface_)->ClearPipeStallBothEnds(iface_, intInPipeRef_) : kIOReturnSuccess;
    IOReturn r4 = outPipeRef_ ? (*iface_)->ClearPipeStallBothEnds(iface_, outPipeRef_) : kIOReturnSuccess;
    return r1 == kIOReturnSuccess && r2 == kIOReturnSuccess && r3 == kIOReturnSuccess && r4 == kIOReturnSuccess;
}

void NTIDUSBDevice::drainInEndpoint(uint32_t timeoutMs, uint32_t maxReads) {
    if (!iface_ || inPipeRef_ == 0)
        return;
    uint8_t buf[512];
    for (uint32_t i = 0; i < maxReads; i++) {
        size_t got = 0;
        if (!bulkRead(buf, sizeof(buf), got, timeoutMs) || got == 0)
            break;
    }
}

void NTIDUSBDevice::drainAltInEndpoint(uint32_t timeoutMs, uint32_t maxReads) {
    if (!iface_ || inAltPipeRef_ == 0)
        return;
    uint8_t buf[512];
    for (uint32_t i = 0; i < maxReads; i++) {
        size_t got = 0;
        if (!bulkReadAlt(buf, sizeof(buf), got, timeoutMs) || got == 0)
            break;
    }
}

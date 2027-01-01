//
// ntid_usb_iokit.hpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#ifndef NTID_USB_IOKIT_HPP
#define NTID_USB_IOKIT_HPP

#include <IOKit/IOCFPlugIn.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/usb/IOUSBLib.h>
#include <stddef.h>
#include <stdint.h>
#include <string>
#include <vector>

struct NTIDUSBDeviceInfo {
    uint16_t vendorID {0};
    uint16_t productID {0};
    uint32_t locationID {0};
    std::string productName;
};

class NTIDUSBDevice {
public:
    NTIDUSBDevice() = default;
    ~NTIDUSBDevice();

    NTIDUSBDevice(const NTIDUSBDevice &) = delete;
    NTIDUSBDevice &operator=(const NTIDUSBDevice &) = delete;

    static std::vector<NTIDUSBDeviceInfo> enumerateDevices(uint16_t vendorFilter = 0, uint16_t productFilter = 0);

    bool open(uint16_t vendorID,
              uint16_t productID,
              uint8_t interfaceNumber,
              uint8_t bulkOutAddr,
              uint8_t bulkInAddr,
              std::string *errorOut = nullptr,
              uint8_t bulkInAltAddr = 0);

    bool openWithEndpoints(uint16_t vendorID,
                           uint16_t productID,
                           uint8_t interfaceNumber,
                           uint8_t bulkOutAddr,
                           uint8_t bulkInAddr,
                           uint8_t bulkIn2Addr,
                           uint8_t intInAddr,
                           bool resetBeforeOpen = false,
                           std::string *errorOut = nullptr);

    void close();
    bool isOpen() const { return iface_ != nullptr; }

    bool resetDevice(std::string *errorOut = nullptr);
    bool reEnumerateDevice(std::string *errorOut = nullptr);

    bool bulkWrite(const uint8_t *data, size_t length, uint32_t timeoutMs, std::string *errorOut = nullptr);
    bool bulkRead(uint8_t *buffer,
                  size_t capacity,
                  size_t &bytesRead,
                  uint32_t timeoutMs,
                  bool *timedOut = nullptr,
                  std::string *errorOut = nullptr);
    bool bulkReadAlt(uint8_t *buffer,
                     size_t capacity,
                     size_t &bytesRead,
                     uint32_t timeoutMs,
                     bool *timedOut = nullptr,
                     std::string *errorOut = nullptr);
    bool interruptRead(uint8_t *buffer,
                       size_t capacity,
                       size_t &bytesRead,
                       uint32_t timeoutMs,
                       bool *timedOut = nullptr,
                       std::string *errorOut = nullptr);

    void abortTransfers();
    void abortAltIn();
    bool clearStalls();
    void drainInEndpoint(uint32_t timeoutMs = 80, uint32_t maxReads = 32);
    void drainAltInEndpoint(uint32_t timeoutMs = 80, uint32_t maxReads = 32);

    uint16_t vendorID() const { return vendorID_; }
    uint16_t productID() const { return productID_; }
    uint32_t locationID() const { return locationID_; }
    uint16_t maxPacketOut() const { return maxPacketOut_; }
    uint16_t maxPacketIn() const { return maxPacketIn_; }
    uint16_t maxPacketInAlt() const { return maxPacketInAlt_; }
    uint16_t maxPacketIntIn() const { return maxPacketIntIn_; }

private:
    bool bindInterfacePipes(uint8_t interfaceNumber,
                            uint8_t bulkOutAddr,
                            uint8_t bulkInAddr,
                            uint8_t bulkInAltAddr,
                            uint8_t intInAddr,
                            int maxAttempts,
                            std::string *errorOut);
    bool readFromPipe(uint8_t pipeRef,
                      uint8_t *buffer,
                      size_t capacity,
                      size_t &bytesRead,
                      uint32_t timeoutMs,
                      bool *timedOut,
                      std::string *errorOut);
    void closeInterface();

    IOUSBDeviceInterface300 **dev_ {nullptr};
    IOUSBInterfaceInterface300 **iface_ {nullptr};
    CFRunLoopSourceRef asyncSource_ {nullptr};
    uint16_t vendorID_ {0};
    uint16_t productID_ {0};
    uint32_t locationID_ {0};
    uint8_t outPipeRef_ {0};
    uint8_t inPipeRef_ {0};
    uint8_t inAltPipeRef_ {0};
    uint8_t intInPipeRef_ {0};
    uint16_t maxPacketOut_ {64};
    uint16_t maxPacketIn_ {64};
    uint16_t maxPacketInAlt_ {64};
    uint16_t maxPacketIntIn_ {64};
};

#endif

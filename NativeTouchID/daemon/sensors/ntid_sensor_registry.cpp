//
// ntid_sensor_registry.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include "ntid_sensor_registry.hpp"

#include <stdio.h>

#include "elan/ntid_elan_moc.hpp"
#include "elan/ntid_elan_usb.hpp"
#include "goodix533c/ntid_sensor_goodix533c.hpp"
#include "goodixmoc/ntid_goodix_moc.hpp"
#include "gxfp5a8b/ntid_gxfp5a8b.hpp"
#include "validity00ab/ntid_sensor_validity00ab.hpp"

NTIDSensorRegistry &NTIDSensorRegistry::shared() {
    static NTIDSensorRegistry instance;
    return instance;
}

NTIDSensorRegistry::NTIDSensorRegistry() { registerBuiltInDrivers(); }

void NTIDSensorRegistry::registerBuiltInDrivers() {
    registerDriver(NTIDElanMocSensor::staticDescriptor(), []() { return std::make_unique<NTIDElanMocSensor>(); });
    registerDriver(NTIDElanUSBSensor::staticDescriptor(), []() { return std::make_unique<NTIDElanUSBSensor>(); });
    registerDriver(NTIDGoodix533cSensor::staticDescriptor(), []() { return std::make_unique<NTIDGoodix533cSensor>(); });
    registerDriver(NTIDGoodixMocSensor::staticDescriptor(), []() { return std::make_unique<NTIDGoodixMocSensor>(); });
    registerDriver(NTIDGxfp5a8b::staticDescriptor(), []() { return std::make_unique<NTIDGxfp5a8b>(); });
    registerDriver(NTIDValidity00abSensor::staticDescriptor(),
                   []() { return std::make_unique<NTIDValidity00abSensor>(); });
}

void NTIDSensorRegistry::registerDriver(const NTIDSensorDescriptor &desc, Factory factory) {
    if (!desc.id || !factory)
        return;
    entries_.push_back({desc, std::move(factory)});
}

std::unique_ptr<INTIDSensorDriver> NTIDSensorRegistry::createByID(const std::string &driverID) const {
    for (const Entry &entry : entries_) {
        if (driverID == entry.desc.id)
            return entry.factory();
    }
    return nullptr;
}

std::unique_ptr<INTIDSensorDriver> NTIDSensorRegistry::autoSelect(std::string *errorOut) const {
    for (const Entry &entry : entries_) {
        auto driver = entry.factory();
        if (driver && driver->probe())
            return driver;
    }
    if (errorOut) {
        *errorOut = NTIDGxfp5a8b::describe();
        if (errorOut->empty())
            *errorOut = "no supported biometric sensor detected";
    }
    return nullptr;
}

std::string NTIDSensorRegistry::formatSensorList() const {
    std::string out;
    for (const Entry &entry : entries_) {
        auto drv = entry.factory();
        std::string detail;
        bool present = drv && drv->probe(&detail);
        std::string transport;
        if (!entry.desc.usbMatches.empty()) {
            if (entry.desc.usbMatches.size() <= 4U) {
                transport = "usb=";
                for (size_t i = 0; i < entry.desc.usbMatches.size(); i++) {
                    char idBuf[16];
                    snprintf(idBuf,
                             sizeof(idBuf),
                             "%s%04x:%04x",
                             i == 0 ? "" : ",",
                             entry.desc.usbMatches[i].vendorID,
                             entry.desc.usbMatches[i].productID);
                    transport += idBuf;
                }
            } else {
                char sumBuf[40];
                snprintf(sumBuf,
                         sizeof(sumBuf),
                         "usb=%04x:*[%zu]",
                         entry.desc.usbMatches[0].vendorID,
                         entry.desc.usbMatches.size());
                transport = sumBuf;
            }
        } else if (!entry.desc.spiAcpiMatches.empty()) {
            transport = "spi=";
            for (size_t i = 0; i < entry.desc.spiAcpiMatches.size(); i++) {
                if (i > 0)
                    transport += ",";
                transport += entry.desc.spiAcpiMatches[i];
            }
        } else {
            transport = "bus=none";
        }
        char line[512];
        snprintf(line,
                 sizeof(line),
                 "%-14s %-22s present=%d caps=0x%x (%s)%s%s\n",
                 entry.desc.id,
                 transport.c_str(),
                 present ? 1 : 0,
                 entry.desc.capabilities,
                 entry.desc.displayName,
                 detail.empty() ? "" : " - ",
                 detail.c_str());
        out += line;
    }
    return out;
}

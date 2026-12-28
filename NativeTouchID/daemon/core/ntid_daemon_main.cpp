//
// ntid_daemon_main.cpp
// NativeTouchID
//
// Copyright © 2026 lzhoang2801. All rights reserved.
//

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/usb/IOUSBLib.h>
#include <IOKit/usb/USB.h>
#include <dispatch/dispatch.h>
#include <notify.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "bm_wire.h"
#include "ntid_bridge_responder.hpp"
#include "ntid_cf_util.hpp"
#include "ntid_kernel_client.hpp"
#include "ntid_power_monitor.hpp"
#include "../sensors/ntid_sensor_registry.hpp"
#include "../transport/ntid_spi_iokit.hpp"

extern char **environ;

static constexpr const char *kEOSDeviceConnectedNotify = "com.apple.EmbeddedOS.DeviceConnected";
static constexpr uint8_t kIBridgeMacAddress[6] {0xac, 0xde, 0x48, 0x33, 0x44, 0x55};
static constexpr int kStartupMaxAttempts = 10;
static constexpr useconds_t kStartupRetryDelayUs = 200000U;
static constexpr int kSensorOpenMaxAttempts = 3;
static constexpr useconds_t kSensorOpenRetryDelayUs = 300000U;
static constexpr int64_t kDetachGraceDelayNs = 5LL * NSEC_PER_SEC;

static int runIfconfig(char *const argv[]) {
    pid_t pid = -1;
    int rc = posix_spawn(&pid, "/sbin/ifconfig", nullptr, nullptr, argv, environ);
    if (rc != 0)
        return rc;
    int status = 0;
    if (waitpid(pid, &status, 0) < 0)
        return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static bool configureInterfaceAddress(const char *ifName, bool add) {
    char ifBuf[32];
    strlcpy(ifBuf, ifName, sizeof(ifBuf));
    char addrBuf[64];
    strlcpy(addrBuf, BM_EOS_LINK_LOCAL_ADDR, sizeof(addrBuf));

    char *addrArgs[] {
        const_cast<char *>("ifconfig"),
        ifBuf,
        const_cast<char *>("inet6"),
        addrBuf,
        const_cast<char *>("prefixlen"),
        const_cast<char *>("64"),
        const_cast<char *>(add ? "alias" : "-alias"),
        nullptr,
    };
    return runIfconfig(addrArgs) == 0;
}

static void postEOSDeviceConnected(bool connected) {
    int token = 0;
    if (notify_register_check(kEOSDeviceConnectedNotify, &token) == NOTIFY_STATUS_OK) {
        notify_set_state(token, connected ? 1ULL : 0ULL);
        notify_cancel(token);
    }
    notify_post(kEOSDeviceConnectedNotify);
}

static CFRef<CFMutableDictionaryRef> createUSBDeviceMatching(uint16_t vendorID, uint16_t productID) {
    CFRef<CFMutableDictionaryRef> matching(IOServiceMatching(kIOUSBDeviceClassName));
    if (!matching || !cfDictSetInt32(matching.get(), CFSTR(kUSBVendorID), vendorID))
        return {};
    if (productID != 0) {
        if (!cfDictSetInt32(matching.get(), CFSTR(kUSBProductID), productID))
            return {};
    } else {
        // IOUSBHostDevice rejects idVendor-only dictionaries without an explicit idProduct wildcard.
        CFDictionarySetValue(matching.get(), CFSTR(kUSBProductID), CFSTR("*"));
    }
    return matching;
}

static uint16_t readUSBProductID(io_service_t svc) {
    CFRef<CFTypeRef> prop(IORegistryEntryCreateCFProperty(svc, CFSTR(kUSBProductID), kCFAllocatorDefault, 0));
    int64_t val = 0;
    return cfGetInt64(prop.get(), val) ? static_cast<uint16_t>(val) : 0U;
}

struct NTIDDaemonController;

struct NTIDServiceWatch {
    NTIDDaemonController *controller {nullptr};
    std::string driverID;
    uint16_t vendorID {0};
    uint16_t productID {0};
    std::unordered_set<uint16_t> productIDs;
    std::string spiAcpiID;
    io_iterator_t matchIter {IO_OBJECT_NULL};
    io_iterator_t termIter {IO_OBJECT_NULL};
};

struct NTIDDaemonController {
    NTIDKernelClient *kernelClient {nullptr};
    NTIDResponderConfig cfg {};
    NTIDSensorInitOptions sensorOpts {};
    dispatch_queue_t lifecycleQueue {nullptr};
    dispatch_semaphore_t stopSem {nullptr};
    IONotificationPortRef notifyPort {nullptr};
    std::vector<std::unique_ptr<NTIDServiceWatch>> watches;

    std::atomic<bool> shutdownRequested {false};
    bool shutdownDone {false};

    bool sessionActive {false};
    std::string activeDriverID;
    uint64_t activeEntryID {0};
    bool pendingDetach {false};
    uint64_t detachGeneration {0};
    std::unique_ptr<INTIDSensorDriver> sensor;
    std::unique_ptr<NTIDBridgeResponder> responder;
    NTIDPowerMonitor powerMonitor;
    bool ifconfigAdded {false};
    bool availabilitySet {false};
    bool bridgePublished {false};

    void deactivateSession() {
        pendingDetach = false;
        ++detachGeneration;
        if (bridgePublished)
            postEOSDeviceConnected(false);

        powerMonitor.stop();

        if (bridgePublished && kernelClient && kernelClient->isOpen())
            (void)kernelClient->unpublishEOSBridge();
        bridgePublished = false;

        if (availabilitySet && kernelClient && kernelClient->isOpen())
            (void)kernelClient->setAvailability(false, 1U);
        availabilitySet = false;

        // Stop sensor worker first so it cannot fire callbacks into a stopped responder.
        if (sensor)
            sensor->close();
        if (responder)
            responder->stop();

        responder.reset();
        sensor.reset();

        if (ifconfigAdded) {
            (void)configureInterfaceAddress(BM_EOS_INTERFACE_NAME, false);
            ifconfigAdded = false;
        }

        sessionActive = false;
        activeDriverID.clear();
        activeEntryID = 0;
    }

    bool activateSession(const std::string &driverID, uint16_t vendorID, uint16_t productID, uint64_t entryID) {
        if (sessionActive || shutdownRequested.load())
            return false;

        auto drv = NTIDSensorRegistry::shared().createByID(driverID);
        if (!drv) {
            fprintf(stderr, "[ntid:error] failed to create sensor driver '%s'\n", driverID.c_str());
            return false;
        }

        if (!configureInterfaceAddress(BM_EOS_INTERFACE_NAME, true)) {
            fprintf(stderr, "[ntid:error] failed to assign %s to %s\n", BM_EOS_LINK_LOCAL_ADDR, BM_EOS_INTERFACE_NAME);
            return false;
        }
        ifconfigAdded = true;

        sensor = std::move(drv);
        responder = std::make_unique<NTIDBridgeResponder>(kernelClient, sensor.get(), cfg);

        NTIDBridgeResponder *rawResponder = responder.get();
        NTIDSensorCallbacks cbs {};
        cbs.onFingerDown = [rawResponder]() { rawResponder->handleSensorFingerDown(); };
        cbs.onFingerUp = [rawResponder]() { rawResponder->handleSensorFingerUp(); };
        cbs.onCaptureFeedback = [rawResponder](uint64_t opId, NTIDCaptureFeedback feedback) {
            rawResponder->handleSensorCaptureFeedback(feedback, opId);
        };
        cbs.onEnrollProgress = [rawResponder](uint64_t opId, uint32_t completed, uint32_t target) {
            rawResponder->handleSensorEnrollProgress(completed, target, opId);
        };
        cbs.onEnrollCompleted = [rawResponder](uint64_t opId, const std::vector<uint8_t> &templateBlob) {
            rawResponder->handleSensorEnrollCompleted(templateBlob, opId);
        };
        cbs.onEnrollFailed = [rawResponder](uint64_t opId, const std::string &reason) {
            rawResponder->handleSensorEnrollFailed(reason, opId);
        };
        cbs.onMatchResult = [rawResponder](uint64_t opId,
                                           uint32_t uid,
                                           const uint8_t uuid[16],
                                           const std::vector<uint8_t> *updatedBlob) {
            if (!uuid)
                return;
            std::vector<uint8_t> blobCopy = updatedBlob ? *updatedBlob : std::vector<uint8_t> {};
            rawResponder->handleSensorMatch(uid, uuid, std::move(blobCopy), opId);
        };
        cbs.onNoMatch = [rawResponder](uint64_t opId) { rawResponder->handleSensorNoMatch(opId); };
        cbs.onStaleIdentity = [rawResponder](uint32_t uid, const uint8_t uuid[16]) {
            rawResponder->handleSensorStaleIdentity(uid, uuid);
        };
        cbs.onLog = [verbose = cfg.verbose](const std::string &msg) {
            if (verbose)
                fprintf(stderr, "%s\n", msg.c_str());
        };

        NTIDSensorInitOptions openOpts = sensorOpts;
        openOpts.matchedVendorID = vendorID;
        openOpts.matchedProductID = productID;
        openOpts.matchedRegistryEntryID = entryID;

        std::string sensorErr;
        bool opened = false;
        for (int attempt = 0; attempt < kSensorOpenMaxAttempts && !shutdownRequested.load(); attempt++) {
            if (sensor->open(openOpts, cbs, &sensorErr)) {
                opened = true;
                break;
            }
            if (attempt + 1 < kSensorOpenMaxAttempts && !shutdownRequested.load())
                usleep(kSensorOpenRetryDelayUs);
        }
        if (!opened) {
            if (!shutdownRequested.load())
                fprintf(stderr,
                        "[ntid:error] failed to open sensor '%s': %s\n",
                        sensor->descriptor().id,
                        sensorErr.c_str());
            deactivateSession();
            return false;
        }

        if (!responder->start()) {
            deactivateSession();
            return false;
        }

        (void)powerMonitor.start([rawSensor = sensor.get()]() { rawSensor->prepareForSleep(); },
                                 [rawSensor = sensor.get()]() { rawSensor->handleWake(); });

        IOReturn availRet = kernelClient->setAvailability(true, 1U);
        if (availRet != kIOReturnSuccess) {
            fprintf(stderr, "[ntid:error] setAvailability(true) failed: 0x%x\n", availRet);
            deactivateSession();
            return false;
        }
        availabilitySet = true;

        IOReturn pubRet = kernelClient->publishEOSBridge(BM_EOS_INTERFACE_NAME, kIBridgeMacAddress);
        if (pubRet != kIOReturnSuccess) {
            fprintf(stderr, "[ntid:error] publishEOSBridge(%s) failed: 0x%x\n", BM_EOS_INTERFACE_NAME, pubRet);
            deactivateSession();
            return false;
        }
        bridgePublished = true;

        sessionActive = true;
        activeDriverID = driverID;
        activeEntryID = entryID;
        postEOSDeviceConnected(true);
        if (cfg.verbose)
            fprintf(stderr,
                    "[ntid] ready (sensor=%s control=%s)\n",
                    sensor->statusSummary().c_str(),
                    NTID_CONTROL_SOCKET_PATH);
        return true;
    }

    void scanExistingSensors() {
        if (sessionActive || shutdownRequested.load())
            return;
        for (const auto &watch : watches) {
            if (sessionActive || shutdownRequested.load())
                break;
            CFRef<CFMutableDictionaryRef> matching =
                watch->spiAcpiID.empty()
                    ? createUSBDeviceMatching(watch->vendorID, watch->productID)
                    : CFRef<CFMutableDictionaryRef>(NTIDSPIDevice::createBridgeMatching(watch->spiAcpiID.c_str()));
            if (!matching)
                continue;
            io_iterator_t iter = IO_OBJECT_NULL;
            kern_return_t kr = IOServiceGetMatchingServices(kIOMainPortDefault, matching.release(), &iter);
            if (kr != KERN_SUCCESS || iter == IO_OBJECT_NULL)
                continue;
            io_service_t svc = IO_OBJECT_NULL;
            while ((svc = IOIteratorNext(iter)) != IO_OBJECT_NULL) {
                uint64_t entryID = 0;
                (void)IORegistryEntryGetRegistryEntryID(svc, &entryID);
                uint16_t pid = watch->productID;
                if (watch->spiAcpiID.empty() && pid == 0)
                    pid = readUSBProductID(svc);
                IOObjectRelease(svc);
                if (watch->spiAcpiID.empty() && !watch->productIDs.empty() && watch->productIDs.count(pid) == 0)
                    continue;
                if (!sessionActive && !shutdownRequested.load() && entryID != 0)
                    (void)activateSession(watch->driverID, watch->vendorID, pid, entryID);
            }
            IOObjectRelease(iter);
        }
    }

    void handleMatched(NTIDServiceWatch *watch, io_iterator_t iter) {
        const std::string driverID = watch->driverID;
        const uint16_t vendorID = watch->vendorID;
        const bool filterBySet = watch->spiAcpiID.empty() && !watch->productIDs.empty();
        std::vector<std::pair<uint64_t, uint16_t>> matched;
        io_service_t svc = IO_OBJECT_NULL;
        while ((svc = IOIteratorNext(iter)) != IO_OBJECT_NULL) {
            uint64_t entryID = 0;
            (void)IORegistryEntryGetRegistryEntryID(svc, &entryID);
            uint16_t pid = watch->productID;
            if (watch->spiAcpiID.empty() && pid == 0)
                pid = readUSBProductID(svc);
            IOObjectRelease(svc);
            if (filterBySet && watch->productIDs.count(pid) == 0)
                continue;
            if (entryID != 0)
                matched.push_back({entryID, pid});
        }
        for (const auto &item : matched) {
            if (shutdownRequested.load())
                break;
            if (sessionActive) {
                if (pendingDetach && driverID == activeDriverID) {
                    activeEntryID = item.first;
                    pendingDetach = false;
                    ++detachGeneration;
                    if (cfg.verbose)
                        fprintf(stderr,
                                "[ntid] sensor '%s' reattached (entry=0x%llx); resuming active session\n",
                                activeDriverID.c_str(),
                                static_cast<unsigned long long>(item.first));
                    if (sensor)
                        sensor->handleWake();
                }
                break;
            }
            (void)activateSession(driverID, vendorID, item.second, item.first);
        }
    }

    void handleTerminated(io_iterator_t iter) {
        bool detachedActive = false;
        io_service_t svc = IO_OBJECT_NULL;
        while ((svc = IOIteratorNext(iter)) != IO_OBJECT_NULL) {
            uint64_t entryID = 0;
            (void)IORegistryEntryGetRegistryEntryID(svc, &entryID);
            IOObjectRelease(svc);
            if (sessionActive && entryID != 0 && entryID == activeEntryID)
                detachedActive = true;
        }
        if (detachedActive && !shutdownRequested.load()) {
            // Internal USB sensors commonly re-enumerate on wake from S3 sleep.
            // Hold the EOS bridge and biometrickitd TCP session alive for a short grace window
            // so biometrickitd does not enter its ~25s reconnect backoff.
            activeEntryID = 0;
            pendingDetach = true;
            const uint64_t gen = ++detachGeneration;
            if (cfg.verbose)
                fprintf(stderr,
                        "[ntid] sensor '%s' detached; holding EOS bridge during re-enumeration grace window\n",
                        activeDriverID.c_str());
            if (sensor)
                sensor->prepareForSleep();

            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, kDetachGraceDelayNs), lifecycleQueue, ^{
                if (shutdownRequested.load() || !sessionActive || !pendingDetach || detachGeneration != gen)
                    return;
                if (cfg.verbose)
                    fprintf(stderr,
                            "[ntid] sensor '%s' did not reattach; entering standby\n",
                            activeDriverID.c_str());
                deactivateSession();
                scanExistingSensors();
            });
        }
    }

    static void onServiceMatched(void *refCon, io_iterator_t iter) {
        auto *watch = static_cast<NTIDServiceWatch *>(refCon);
        if (watch && watch->controller)
            watch->controller->handleMatched(watch, iter);
    }

    static void onServiceTerminated(void *refCon, io_iterator_t iter) {
        auto *watch = static_cast<NTIDServiceWatch *>(refCon);
        if (watch && watch->controller)
            watch->controller->handleTerminated(iter);
    }

    void addWatch(std::unique_ptr<NTIDServiceWatch> watch,
                  CFRef<CFMutableDictionaryRef> matchDict,
                  CFRef<CFMutableDictionaryRef> termDict) {
        if (!matchDict || !termDict)
            return;
        kern_return_t krMatch = IOServiceAddMatchingNotification(notifyPort,
                                                                 kIOFirstMatchNotification,
                                                                 matchDict.release(),
                                                                 &onServiceMatched,
                                                                 watch.get(),
                                                                 &watch->matchIter);
        kern_return_t krTerm = IOServiceAddMatchingNotification(notifyPort,
                                                                kIOTerminatedNotification,
                                                                termDict.release(),
                                                                &onServiceTerminated,
                                                                watch.get(),
                                                                &watch->termIter);
        if (krMatch != KERN_SUCCESS || krTerm != KERN_SUCCESS) {
            if (watch->matchIter != IO_OBJECT_NULL)
                IOObjectRelease(watch->matchIter);
            if (watch->termIter != IO_OBJECT_NULL)
                IOObjectRelease(watch->termIter);
            return;
        }
        NTIDServiceWatch *rawWatch = watch.get();
        watches.push_back(std::move(watch));
        io_service_t svc = IO_OBJECT_NULL;
        while ((svc = IOIteratorNext(rawWatch->termIter)) != IO_OBJECT_NULL)
            IOObjectRelease(svc);
    }

    bool startWatching(const std::vector<NTIDSensorDescriptor> &targets) {
        notifyPort = IONotificationPortCreate(kIOMainPortDefault);
        if (!notifyPort) {
            fprintf(stderr, "[ntid:error] IONotificationPortCreate failed\n");
            return false;
        }
        IONotificationPortSetDispatchQueue(notifyPort, lifecycleQueue);

        for (const NTIDSensorDescriptor &desc : targets) {
            std::unordered_map<uint16_t, std::unordered_set<uint16_t>> byVendor;
            for (const NTIDUSBMatchID &matchID : desc.usbMatches) {
                if (matchID.vendorID != 0 && matchID.productID != 0)
                    byVendor[matchID.vendorID].insert(matchID.productID);
            }
            for (auto &kv : byVendor) {
                auto watch = std::make_unique<NTIDServiceWatch>();
                watch->controller = this;
                watch->driverID = desc.id;
                watch->vendorID = kv.first;
                if (kv.second.size() == 1U) {
                    const uint16_t pid = *kv.second.begin();
                    watch->productID = pid;
                    addWatch(std::move(watch),
                             createUSBDeviceMatching(kv.first, pid),
                             createUSBDeviceMatching(kv.first, pid));
                } else {
                    watch->productIDs = std::move(kv.second);
                    addWatch(
                        std::move(watch), createUSBDeviceMatching(kv.first, 0), createUSBDeviceMatching(kv.first, 0));
                }
            }
            for (const char *acpiID : desc.spiAcpiMatches) {
                if (!acpiID || !acpiID[0])
                    continue;
                auto watch = std::make_unique<NTIDServiceWatch>();
                watch->controller = this;
                watch->driverID = desc.id;
                watch->spiAcpiID = acpiID;
                addWatch(std::move(watch),
                         CFRef<CFMutableDictionaryRef>(NTIDSPIDevice::createBridgeMatching(acpiID)),
                         CFRef<CFMutableDictionaryRef>(NTIDSPIDevice::createBridgeMatching(acpiID)));
            }
        }

        if (watches.empty()) {
            fprintf(stderr, "[ntid:error] failed to register sensor matching notifications\n");
            return false;
        }

        for (size_t i = 0; i < watches.size() && !shutdownRequested.load(); i++)
            handleMatched(watches[i].get(), watches[i]->matchIter);

        if (!sessionActive && !shutdownRequested.load() && cfg.verbose)
            fprintf(stderr, "[ntid] waiting for supported biometric sensor\n");
        return true;
    }

    void shutdown() {
        if (shutdownDone)
            return;
        shutdownDone = true;

        for (auto &watch : watches) {
            if (watch->matchIter != IO_OBJECT_NULL) {
                IOObjectRelease(watch->matchIter);
                watch->matchIter = IO_OBJECT_NULL;
            }
            if (watch->termIter != IO_OBJECT_NULL) {
                IOObjectRelease(watch->termIter);
                watch->termIter = IO_OBJECT_NULL;
            }
        }
        watches.clear();

        if (notifyPort) {
            IONotificationPortDestroy(notifyPort);
            notifyPort = nullptr;
        }

        deactivateSession();
    }
};

static void printUsage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [options]\n"
            "  --sensor auto|<id>              Select sensor driver (default: auto)\n"
            "  --opt <key>=<value>             Pass driver-specific option (repeatable)\n"
            "  --list-sensors                  List drivers and detected fingerprint sensors\n"
            "  --probe-only                    Probe sensor hardware and exit\n"
            "  --tool <name> [arg]             Run driver-specific standalone utility\n"
            "  --verbose, -v                   Enable diagnostic logging\n",
            prog);
}

int main(int argc, char *argv[]) {
    NTIDResponderConfig cfg {};
    cfg.verbose = false;

    NTIDSensorInitOptions sensorOpts {};
    std::string sensorChoice = "auto";
    std::string toolName;
    std::string toolArg;
    bool listSensorsOnly = false;
    bool probeOnly = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--sensor") == 0 && i + 1 < argc) {
            sensorChoice = argv[++i];
        } else if (strcmp(argv[i], "--opt") == 0 && i + 1 < argc) {
            std::string kv = argv[++i];
            size_t eq = kv.find('=');
            if (eq == std::string::npos || eq == 0) {
                fprintf(stderr, "[ntid:error] --opt requires key=value format\n");
                return 1;
            }
            sensorOpts.driverOptions[kv.substr(0, eq)] = kv.substr(eq + 1);
        } else if (strcmp(argv[i], "--list-sensors") == 0) {
            listSensorsOnly = true;
        } else if (strcmp(argv[i], "--probe-only") == 0) {
            probeOnly = true;
        } else if (strcmp(argv[i], "--tool") == 0 && i + 1 < argc) {
            toolName = argv[++i];
            if (i + 1 < argc && argv[i + 1][0] != '-')
                toolArg = argv[++i];
        } else if (strcmp(argv[i], "--verbose") == 0 || strcmp(argv[i], "-v") == 0) {
            cfg.verbose = true;
            sensorOpts.verbose = true;
        } else {
            printUsage(argv[0]);
            return 1;
        }
    }

    if (listSensorsOnly) {
        std::string list = NTIDSensorRegistry::shared().formatSensorList();
        fputs(list.c_str(), stdout);
        return 0;
    }

    if (probeOnly) {
        std::string summary, err;
        auto drv = sensorChoice == "auto" ? NTIDSensorRegistry::shared().autoSelect(&err)
                                          : NTIDSensorRegistry::shared().createByID(sensorChoice);
        if (!drv && err.empty())
            err = "unknown sensor driver '" + sensorChoice + "'";
        if (!drv || !drv->probeHardwareSummary(summary, &err)) {
            fprintf(stderr, "[ntid:error] hardware probe failed: %s\n", err.c_str());
            return 1;
        }
        printf("%s\n", summary.c_str());
        return 0;
    }

    if (!toolName.empty()) {
        std::string output, err;
        auto drv = sensorChoice == "auto" ? NTIDSensorRegistry::shared().autoSelect(&err)
                                          : NTIDSensorRegistry::shared().createByID(sensorChoice);
        if (!drv && err.empty())
            err = "unknown sensor driver '" + sensorChoice + "'";
        if (!drv || !drv->runStandaloneTool(toolName, toolArg, output, &err)) {
            fprintf(stderr, "[ntid:error] tool '%s' failed: %s\n", toolName.c_str(), err.c_str());
            return 1;
        }
        printf("%s\n", output.c_str());
        return 0;
    }

    if (geteuid() != 0) {
        fprintf(stderr, "[ntid:error] daemon mode requires root (use --list-sensors for read-only inspection)\n");
        return 1;
    }

    std::vector<NTIDSensorDescriptor> watchedSensors;
    for (const auto &entry : NTIDSensorRegistry::shared().entries()) {
        if (entry.desc.usbMatches.empty() && entry.desc.spiAcpiMatches.empty())
            continue;
        if (sensorChoice == "auto" || sensorChoice == entry.desc.id)
            watchedSensors.push_back(entry.desc);
    }
    if (watchedSensors.empty()) {
        fprintf(stderr, "[ntid:error] unknown or unsupported sensor '%s'\n", sensorChoice.c_str());
        return 1;
    }

    NTIDKernelClient kernelClient;
    bool kextOpened = false;
    IOReturn openErr = kIOReturnNotFound;
    for (int attempt = 0; attempt < kStartupMaxAttempts; attempt++) {
        if (kernelClient.open(&openErr)) {
            kextOpened = true;
            break;
        }
        if (attempt + 1 < kStartupMaxAttempts)
            usleep(kStartupRetryDelayUs);
    }
    if (!kextOpened) {
        if (openErr == kIOReturnNotFound) {
            fprintf(stderr, "[ntid] NativeTouchID.kext is not active; exiting\n");
            return 0;
        }
        fprintf(stderr, "[ntid:error] failed to open NativeTouchID UserClient (0x%x)\n", openErr);
        return 1;
    }

    NativeTouchIDStatusOut kextStatus {};
    IOReturn statusRet = kernelClient.getStatus(kextStatus);
    if (statusRet != kIOReturnSuccess) {
        fprintf(stderr, "[ntid:error] NativeTouchID.kext getStatus failed: 0x%x\n", statusRet);
        return 1;
    }
    if (kextStatus.abiVersion != NTID_ABI_VERSION) {
        fprintf(stderr,
                "[ntid:error] NativeTouchID.kext ABI mismatch (kext=%u daemon=%u)\n",
                kextStatus.abiVersion,
                NTID_ABI_VERSION);
        return 1;
    }
    if ((kextStatus.flags & kNTIDStatusACMPatched) == 0U) {
        fprintf(stderr, "[ntid:error] NativeTouchID.kext ACM patch inactive (flags=0x%x)\n", kextStatus.flags);
        return 1;
    }

    NTIDDaemonController controller {};
    controller.kernelClient = &kernelClient;
    controller.cfg = cfg;
    controller.sensorOpts = sensorOpts;
    controller.lifecycleQueue = dispatch_queue_create("com.lzhoang2801.ntid.lifecycle", DISPATCH_QUEUE_SERIAL);
    controller.stopSem = dispatch_semaphore_create(0);
    if (!controller.lifecycleQueue || !controller.stopSem) {
        if (controller.stopSem)
            dispatch_release(controller.stopSem);
        if (controller.lifecycleQueue)
            dispatch_release(controller.lifecycleQueue);
        return 1;
    }

    signal(SIGINT, SIG_IGN);
    signal(SIGTERM, SIG_IGN);
    dispatch_source_t sigIntSrc =
        dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGINT, 0, controller.lifecycleQueue);
    dispatch_source_t sigTermSrc =
        dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGTERM, 0, controller.lifecycleQueue);
    NTIDDaemonController *ctrlPtr = &controller;
    dispatch_block_t onSignal = ^{
        ctrlPtr->shutdownRequested.store(true);
        ctrlPtr->shutdown();
        dispatch_semaphore_signal(ctrlPtr->stopSem);
    };
    if (sigIntSrc) {
        dispatch_source_set_event_handler(sigIntSrc, onSignal);
        dispatch_resume(sigIntSrc);
    }
    if (sigTermSrc) {
        dispatch_source_set_event_handler(sigTermSrc, onSignal);
        dispatch_resume(sigTermSrc);
    }

    __block bool watchStarted = false;
    dispatch_sync(controller.lifecycleQueue, ^{
        watchStarted = ctrlPtr->startWatching(watchedSensors);
    });
    if (watchStarted)
        dispatch_semaphore_wait(controller.stopSem, DISPATCH_TIME_FOREVER);

    if (sigIntSrc) {
        dispatch_source_cancel(sigIntSrc);
        dispatch_release(sigIntSrc);
    }
    if (sigTermSrc) {
        dispatch_source_cancel(sigTermSrc);
        dispatch_release(sigTermSrc);
    }
    dispatch_sync(controller.lifecycleQueue, ^{
        ctrlPtr->shutdown();
    });
    dispatch_release(controller.stopSem);
    dispatch_release(controller.lifecycleQueue);
    return watchStarted ? 0 : 1;
}

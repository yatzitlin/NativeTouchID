# Synaptics / Validity VFS7552 (`validity00ab`) Driver Guide

This document describes the architecture, configuration, dual-boot interoperability, CLI commands, and troubleshooting procedures for the `validity00ab` driver in NativeTouchID.

## 1. Supported Hardware

| Property | Value |
|---|---|
| Driver ID | `validity00ab` |
| USB VID:PID | `138a:00ab` (Validity), `06cb:00b7` (Synaptics) |
| Silicon Profiles | `0x0190:0x0070` (HP EliteBook 840 G5 / `0xd51` variant), `0x0190:0x0d51`, `0x0190:0x0969`, `0x0190:0x0199` |
| Matching Mode | Match-on-Chip (`StgWindsor` on-chip database) |
| Transport Security | TLS 1.2 ECDH-ECDSA (`0xC005`) with GWK-encrypted client key stored in SPI flash partition 1 |

## 2. Architecture & Dual-Boot Safety with Windows Hello

The VFS7552 stores its TLS pairing credentials in SPI flash **partition 1** and its fingerprint templates in the on-chip **`StgWindsor`** database (partition 4).

### Key Derivation (GWK)
- The sensor encrypts the TLS client private key block in partition 1 using AES-256-CBC + HMAC-SHA256 keys derived from the host machine's SMBIOS/DMI **`hw_product`** (System Product Name) and **`hw_serial`** (System Serial Number) via TLS PRF (`"GWK" || hw_product || 0x00 || hw_serial || 0x00`).
- Because macOS Hackintosh SMBIOS values (`MacBookPro...`) differ from the laptop's real motherboard DMI values used by Windows, `validity00ab` reads the real DMI strings from `/var/db/NativeTouchID/validity00ab.conf` instead of macOS SMBIOS.
- **No DPAPI / PSK extraction is required** on dual-boot machines: once Windows Hello has paired the sensor, macOS derives the exact same GWK from `hw_product` + `hw_serial` and shares partition 1 read-only.

### On-Chip User Isolation (`StgWindsor` & Scoped `0x5E` Matching)
- macOS users are stored in `StgWindsor` under a dedicated synthetic Windows-SID-compatible identity:
  `S-1-5-21-1314146372-1953460579-1751737421-<uid>` (`"NTIDtouchid1"` + macOS UID).
- This never collides with real Windows Hello user SIDs, and Windows does not delete non-Windows SIDs from `StgWindsor`.
- During macOS verification, `validity00ab` sends scoped `CmdMatch5E` requests (`storageDbId` + `userDbId`) for each macOS user present in the gallery, and passes the returned `matchHandle` to `0x60` and `0x62` (skipping `0x62` when the sensor returns `0xCA` / `0x0431` no-match).
- By default (`allow_windows_hello_match=0`), fingerprints enrolled only in Windows Hello are **rejected** on macOS.
- The driver **never modifies** Windows CommonData keys (`0x0102` MachineGuid / `0x0103`) or partition 1 during normal operation.

### Strict 2-Pass Stale DB Auto-Prune
- If Windows Hello resets the on-chip database (or fingerprints are deleted outside macOS), macOS's local `/var/db/NativeTouchID` store can retain stale template references whose `(userDbId, fingerDbId)` slots no longer exist on the chip.
- When `auto_prune_stale_db=1` (default), `validity00ab` checks on-chip slot liveness before matching using **2 consecutive error-free reads** separated by 150 ms:
  - If any USB/protocol I/O error occurs during either pass, pruning is **aborted** (zero risk of wiping valid identities due to a transient USB glitch).
  - Only slots confirmed absent in both clean passes are pruned from the macOS store, followed by a `BM_STATUS_REINIT_SENSOR` notification so System Settings stays in sync.

## 3. Configuration File

Path: `/var/db/NativeTouchID/validity00ab.conf` (root-readable, `0600` recommended).

```ini
# Required: Real motherboard DMI strings (NOT Hackintosh SMBIOS values)
hw_product = <System Product Name>
hw_serial = <System Serial Number>

# Optional: Allow Windows Hello-only fingerprints to unlock macOS (default: 0)
# 0 = strict macOS-only scoped 0x5E matching (recommended)
# 1 = fallback to unfiltered on-chip match if scoped match returns no-match
allow_windows_hello_match = 0

# Optional: Automatically remove stale macOS identities when on-chip slots vanish (default: 1)
# Protected by strict 2-pass clean verification (aborts on any USB/IO error)
auto_prune_stale_db = 1
```

### How to Find `hw_product` and `hw_serial`
- **Windows (PowerShell / CMD):**
  ```powershell
  Get-CimInstance Win32_ComputerSystemProduct | Select-Object Name, IdentifyingNumber
  ```
  (`Name` -> `hw_product`, `IdentifyingNumber` -> `hw_serial`)
- **Linux:**
  ```sh
  cat /sys/class/dmi/id/product_name
  sudo cat /sys/class/dmi/id/product_serial
  ```
- **BIOS / UEFI Setup:** Look under *System Information* -> *Product Name* and *Serial Number*.

Create the file on macOS:
```sh
sudo mkdir -p /var/db/NativeTouchID
sudo tee /var/db/NativeTouchID/validity00ab.conf >/dev/null <<'EOF'
hw_product = <System Product Name>
hw_serial = <System Serial Number>
allow_windows_hello_match = 0
auto_prune_stale_db = 1
EOF
sudo chmod 600 /var/db/NativeTouchID/validity00ab.conf
```

## 4. Setup Scenarios

### Scenario A: Dual-Boot with Windows Hello (Recommended)
1. Pair and set up Windows Hello Fingerprint once in Windows (this provisions SPI flash partition 1 and firmware partition 2).
2. Boot into macOS, ensure your USB port mapping (`USBPorts.kext` / `USBToolBox`) exposes `138a:00ab` (or `06cb:00b7`) cleanly.
3. Create `/var/db/NativeTouchID/validity00ab.conf` with your real `hw_product` and `hw_serial`.
4. Install NativeTouchID (`./install_daemon.sh`) and enroll fingerprints in **System Settings -> Touch ID & Password**.
5. **Do NOT run `factory-pair` or `factory-reset`** — those wipe partition 1 and will break Windows Hello until re-paired in Windows.

### Scenario B: macOS-Only Machine (No Windows / Blank or Unpaired Chip)
If the laptop never had Windows installed or the chip was factory-reset (partition 1 is empty), `validity00ab` can partition and pair the chip directly from macOS:
1. Create `/var/db/NativeTouchID/validity00ab.conf` with any consistent `hw_product` and `hw_serial` (using your real motherboard DMI values is still recommended in case you install Windows later).
2. Stop the daemon if it is running:
   ```sh
   sudo launchctl bootout system /Library/LaunchDaemons/com.lzhoang2801.ntidd.plist 2>/dev/null || true
   ```
3. Inspect the flash state (read-only):
   ```sh
   sudo /usr/local/libexec/ntidd --sensor validity00ab --tool flash-info
   ```
4. Pair the sensor from macOS (erases flash partitions, generates P-256 keypair, signs HS cert, writes partition 1, reboots sensor):
   ```sh
   sudo /usr/local/libexec/ntidd --sensor validity00ab --tool factory-pair confirm
   ```
5. Start the daemon again (or reboot) and enroll fingerprints in **System Settings -> Touch ID & Password**.

## 5. CLI Command Reference

Commands can be issued in two ways:
- **Daemon running (`ntidctl`):** `sudo ntidctl <command> [arg]`
- **Standalone / daemon stopped (`ntidd --tool`):** `sudo /usr/local/libexec/ntidd --sensor validity00ab --tool <command> [arg]`  
  *(Use standalone mode whenever the chip is blank/unpaired and `ntidd` cannot open a TLS session.)*

### Safety Matrix

| Command | Mode | Confirmation Required | Modifies SPI Flash / TLS Partition 1 | Affects Windows Hello | Affects macOS Identities |
|---|---|---|---|---|---|
| `db-info` | `ntidctl` | No | No (read-only) | No | No |
| `flash-info` | `ntidctl` / `ntidd --tool` | No | No (read-only) | No | No |
| `db-del <dbid>` | `ntidctl` | No (explicit ID) | No (DB record only) | Only if `<dbid>` belongs to Windows | Only if `<dbid>` belongs to macOS |
| `db-reset --confirm` | `ntidctl` | **Yes (`--confirm`)** | No (keeps TLS pairing) | **Yes** (deletes all enrolled fingers) | **Yes** (run `ntidctl clear` after) |
| `factory-reset` | `ntidctl` / `ntidd --tool` | **Yes (`--confirm` / `confirm`)** | **Yes** (wipes all partitions & TLS keys) | **Yes** (breaks pairing) | **Yes** (breaks pairing) |
| `factory-pair` | `ntidctl` / `ntidd --tool` | **Yes (`--confirm` / `confirm`)** | **Yes** (wipes & writes new TLS keys) | **Yes** (replaces pairing) | **Yes** (run `ntidctl clear` after) |

### Command Details

- **`sudo ntidctl db-info`**  
  Displays on-chip `StgWindsor` capacity (`total`, `used`, `free`, `records`), active driver flags (`allow_windows_hello_match`, `auto_prune_stale_db`, `stale_db`), and lists every user (`owner=macOS` vs `owner=Windows/Other`) and finger slot (`finger=<dbid> subtype=0x.. size=..`).

- **`sudo ntidctl db-del <record_dbid>`**  
  Deletes a single user or finger record by its numeric `<dbid>` from `db-info`. Useful for cleaning up an orphaned slot without touching other records.

- **`sudo ntidctl db-reset --confirm`**  
  Deletes all user and finger records inside `StgWindsor` while **preserving TLS partition 1**. Both Windows and macOS keep their TLS handshake working, though fingerprints must be re-enrolled. Run `sudo ntidctl clear` afterward to clear the macOS local store.

- **`sudo ntidctl flash-info`** / **`sudo /usr/local/libexec/ntidd --sensor validity00ab --tool flash-info`**  
  Read-only SPI flash inspection (`cmd 0x3E`): prints detected flash IC name (e.g., `W25Q80B`, `MX25V8035F`), total size, sector size, JEDEC ID, and all flash partitions.

- **`sudo ntidctl factory-reset --confirm`** / **`sudo /usr/local/libexec/ntidd --sensor validity00ab --tool factory-reset confirm`**  
  Sends the factory reset sequence (`reset_blob` + `cmd 0x10` + `reboot`), wiping the SPI flash partition table, TLS pairing, and all fingerprints. Sensor reboots into a blank unpartitioned state.

- **`sudo ntidctl factory-pair --confirm`** / **`sudo /usr/local/libexec/ntidd --sensor validity00ab --tool factory-pair confirm`**  
  Full standalone macOS pairing (`factoryReset` if already partitioned -> wait for USB re-enumeration -> `initFlashAndPair` using `hw_product`/`hw_serial` from `validity00ab.conf` -> wipe partitions `1, 2, 5, 6, 4` -> write new TLS partition 1 -> reboot). In `ntidctl` mode, the daemon automatically reconnects after reboot.

## 6. Troubleshooting & Notes for AI Agents

- **`TLS private key HMAC verification failed`**: `hw_product` or `hw_serial` in `/var/db/NativeTouchID/validity00ab.conf` does not match the values used when the sensor was paired (check trailing spaces, capitalization, or typos).
- **`TLS partition on sensor is uninitialized or incomplete`**: Sensor has not been paired yet. Pair once in Windows Hello (dual-boot) or run `sudo /usr/local/libexec/ntidd --sensor validity00ab --tool factory-pair confirm` (macOS-only).
- **Sensor stuck or not responding after sleep/reboot**: `validity00ab` resets the USB device on open and sends `reboot` (`05 02 00`) on clean shutdown to avoid leaking TLS sessions. If wedged, restart `ntidd` or check macOS USB port mapping.
- **Note on `ntidd --tool` argument parsing**: `ntid_daemon_main.cpp` treats arguments starting with `-` as top-level flags, so standalone tool calls use `confirm` (without leading `--`), whereas `ntidctl` uses `--confirm`.
- **Source files**: All driver code lives in `NativeTouchID/daemon/sensors/validity00ab/`:
  - `ntid_sensor_validity00ab.hpp/.cpp` — `INTIDSensorDriver` implementation, DMI config loader, strict 2-pass stale DB pruning, `handleControlCommand`, `runStandaloneTool`.
  - `validity00ab_proto.hpp/.cpp` — sensor protocol, calibration, capture, scoped `0x5E` matching, `StgWindsor` DB, `getFlashInfo`, `factoryReset`, `initFlashAndPair`.
  - `validity00ab_tls.hpp/.cpp` — TLS 1.2 ECDH-ECDSA (`0xC005`), P-256 scalar multiplication, GWK derivation, HS cert signing, `makeTlsFlash`.
  - `validity00ab_tables.hpp` & `validity00ab_pair_tables.hpp` — capture programs, calibration blobs, SPI flash IC table, `reset_blob`, `crt_hardcoded`, `partition_signature`.

# Ring0Telemetry

A passive Windows x64 kernel-mode (`Ring 0`) telemetry driver and user-mode **Python statistical anomaly detection engine** built with **C++**, the **Windows Driver Kit (WDK)**, and **PowerShell** deployment automation.

`Ring0Telemetry` observes process lifecycle events and cross-process handle requests from kernel space without modifying or stripping access rights, streams batched telemetry packets to user mode via `DeviceIoControl`, and analyzes behavioral patterns using handle-rate metrics and **Shannon entropy**.

---

## Architecture Overview

```text
+-----------------------------------------------------------------------+
|  User Mode (Ring 3)                                                   |
|  └── analyzer/anomaly_detector.py                                     |
|       ├── DeviceIoControl Poller (IOCTL_RING0_FETCH_EVENTS)           |
|       ├── Handle Request Rate & Access-Mask Profiler                  |
|       └── Shannon Entropy & Statistical Anomaly Scoring Engine        |
+-----------------------------------+-----------------------------------+
                                    |  Buffered IOCTL Transfer
+-----------------------------------v-----------------------------------+
|  Windows Kernel (Ring 0)                                              |
|  └── driver/driver.cpp (WDM Telemetry Sensor)                         |
|       ├── ObRegisterCallbacks (PreObProcessCallback - Passive Mode)   |
|       ├── PsSetCreateProcessNotifyRoutineEx (Process Create/Exit)     |
|       └── Spinlock-Synchronized Non-Paged Ring Buffer                 |
+-----------------------------------------------------------------------+
```

---

## Key Capabilities

### 1. Passive Kernel Handle & Lifecycle Telemetry (`driver/driver.cpp`)
* **Object Manager Callbacks (`ObRegisterCallbacks`):** Registers a `PreObProcessCallback` to observe `OB_OPERATION_HANDLE_CREATE` and `OB_OPERATION_HANDLE_DUPLICATE` operations—capturing source/target PIDs and requested access masks (such as `PROCESS_VM_READ`, `PROCESS_VM_WRITE`, and `PROCESS_VM_OPERATION`) strictly in passive observation mode without altering handle permissions.
* **Process Lifecycle Tracking (`PsSetCreateProcessNotifyRoutineEx`):** Records process creation and termination events along with parent-child process lineage.
* **Lock-Protected Non-Paged Ring Buffer:** Stores high-frequency kernel events inside a pre-allocated non-paged pool (`ExAllocatePool2`) guarded by a `KSPIN_LOCK`, avoiding dynamic memory allocation inside hot callback paths.
* **Batched IOCTL Transport (`IOCTL_RING0_FETCH_EVENTS`):** Drains queued telemetry records into user-mode buffers through `shared/telemetry_protocol.h` structures.

### 2. Statistical Anomaly Detection Engine (`analyzer/anomaly_detector.py`)
* **Behavioral Feature Extraction:** Tracks per-process handle acquisition frequency, privileged memory-access ratios, and target process dispersion over sliding time windows.
* **Shannon Entropy Modeling:** Computes Shannon entropy over target process distributions and access-mask patterns to distinguish routine OS/service activity from anomalous cross-process scanning or memory-inspection behavior.

### 3. Automated WDK CI & Lifecycle Management
* **GitHub Actions Pipeline (`.github/workflows/build.yml`):** Automatically restores NuGet WDK dependencies (`packages.config`), compiles `Ring0Telemetry.sys` via MSBuild (`Directory.Build.props` / `Directory.Build.targets`), test-signs the binary, and packages the release artifacts.
* **One-Command Service Control (`deploy.ps1`):** Automates kernel driver installation, startup, stopping, and clean removal.

---

## Repository Structure

```text
Ring0Telemetry/
├── .github/workflows/
│   └── build.yml                  # Automated WDK build & test-signing workflow
├── driver/
│   ├── driver.cpp                 # ObRegisterCallbacks, process notify, ring buffer & IOCTL handler
│   └── Ring0Telemetry.vcxproj     # WDK kernel driver project configuration
├── shared/
│   └── telemetry_protocol.h       # Shared IOCTL codes and Ring 0 <-> Ring 3 event structures
├── analyzer/
│   └── anomaly_detector.py        # User-mode IOCTL reader & Shannon entropy anomaly scorer
├── deploy.ps1                     # Driver service installation and removal script
├── Directory.Build.props          # Shared MSBuild WDK properties
├── Directory.Build.targets        # Shared MSBuild WDK targets
├── packages.config                # NuGet WDK package dependencies
└── README.md
```

---

## Build & Deployment

### Prerequisites
* Windows 10/11 x64 with **Test Signing** enabled (`bcdedit /set testsigning on` + reboot).
* Administrator privileges to load and unload the kernel-mode telemetry driver.
* Python 3.x (for running `analyzer/anomaly_detector.py`).

### Running the Telemetry Sensor & Analyzer (Administrator PowerShell)
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force

# Install and start the Ring 0 telemetry driver
.\deploy.ps1 -Action Install

# Start real-time user-mode telemetry collection and anomaly scoring
python .\analyzer\anomaly_detector.py

# Stop and uninstall the driver when finished
.\deploy.ps1 -Action Uninstall
```

---

## Disclaimer
This project is developed strictly for **educational and defensive systems research purposes** to study Windows kernel callbacks (`ObRegisterCallbacks`), `DeviceIoControl` telemetry pipelines, and behavioral anomaly detection.

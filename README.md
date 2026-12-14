# Ring0Telemetry

Passive Windows kernel-mode telemetry sensor (`ObRegisterCallbacks` + `PsSetCreateProcessNotifyRoutineEx`) paired with a Python statistical anomaly detection engine.

## Architecture
- **Kernel Sensor (`driver/driver.cpp`)**: Registers passive `ObRegisterCallbacks` (`PsProcessType`) and process lifecycle callbacks, buffering handle creation/duplication events (`PROCESS_VM_READ`, `PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION`) inside a spinlock-protected ring buffer exposed via `IOCTL_RING0_FETCH_EVENTS`.
- **Statistical Engine (`analyzer/anomaly_detector.py`)**: Polls kernel telemetry over `DeviceIoControl` and computes rolling-window request rates, sensitive memory access ratios, target-PID Shannon entropy, and EWMA composite anomaly scores.
- **CI/CD (`build.yml`)**: Automated WDK NuGet build (`/INTEGRITYCHECK`) and test-certificate signing via GitHub Actions.
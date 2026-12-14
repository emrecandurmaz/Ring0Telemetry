import csv
import ctypes
from ctypes import wintypes
import math
import time
from collections import defaultdict, deque

GENERIC_READ = 0x80000000
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
IOCTL_RING0_FETCH_EVENTS = (0x00000022 << 16) | (0x0001 << 14) | (0x801 << 2) | 0

MASK_VM_OPERATION = 0x0008
MASK_VM_READ = 0x0010
MASK_VM_WRITE = 0x0020
SENSITIVE_MASK = MASK_VM_OPERATION | MASK_VM_READ | MASK_VM_WRITE


class TelemetryEvent(ctypes.Structure):
    _pack_ = 1
    _fields_ = [
        ("Timestamp", ctypes.c_uint64),
        ("SourcePid", ctypes.c_uint32),
        ("TargetPid", ctypes.c_uint32),
        ("DesiredAccess", ctypes.c_uint32),
        ("OperationType", ctypes.c_uint32),
        ("SourceName", ctypes.c_char * 16),
    ]


kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.CreateFileW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
    wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE
]
kernel32.CreateFileW.restype = wintypes.HANDLE
kernel32.DeviceIoControl.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
    wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID
]
kernel32.DeviceIoControl.restype = wintypes.BOOL


def shannon_entropy(target_counts):
    total = sum(target_counts.values())
    if total <= 1:
        return 0.0
    entropy = 0.0
    for count in target_counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


def main():
    handle = kernel32.CreateFileW(
        r"\\.\Ring0Telemetry",
        GENERIC_READ,
        0,
        None,
        OPEN_EXISTING,
        0,
        None,
    )
    if handle == INVALID_HANDLE_VALUE:
        err = ctypes.get_last_error()
        raise RuntimeError(f"Ring0Telemetry aygitina baglanilamadi (Win32 Hata: {err}). Yonetici olarak calistirin.")

    batch_size = 512
    buf_type = TelemetryEvent * batch_size
    out_buf = buf_type()
    bytes_returned = wintypes.DWORD(0)

    window_sec = 10.0
    history = defaultdict(deque)
    ewma_scores = defaultdict(float)
    alpha = 0.3

    print("[+] Ring0Telemetry canli izleme basladi (Durdurmak icin Ctrl+C)...")
    print(f"{'PID':<7} {'SUREC':<16} {'HIZ(/s)':<9} {'VM_ORAN':<9} {'ENTROPI':<9} {'SKOR':<8} {'DURUM'}")
    print("-" * 74)

    with open("telemetry_events.csv", "w", newline="", encoding="utf-8") as csv_file:
        writer = csv.writer(csv_file)
        writer.writerow(["Timestamp", "OperationType", "SourcePid", "SourceName", "TargetPid", "DesiredAccessHex", "IsSensitive"])

        try:
            last_report = time.monotonic()
            while True:
                ok = kernel32.DeviceIoControl(
                    handle,
                    IOCTL_RING0_FETCH_EVENTS,
                    None,
                    0,
                    ctypes.byref(out_buf),
                    ctypes.sizeof(out_buf),
                    ctypes.byref(bytes_returned),
                    None,
                )
                now = time.monotonic()

                if ok and bytes_returned.value > 0:
                    count = bytes_returned.value // ctypes.sizeof(TelemetryEvent)
                    for i in range(count):
                        ev = out_buf[i]
                        name = ev.SourceName.decode("latin-1", errors="ignore").strip("\x00") or "unknown"
                        is_sens = int(bool(ev.DesiredAccess & SENSITIVE_MASK))
                        writer.writerow([
                            ev.Timestamp, ev.OperationType, ev.SourcePid,
                            name, ev.TargetPid, hex(ev.DesiredAccess), is_sens
                        ])
                        if ev.OperationType in (1, 2):
                            history[ev.SourcePid].append((now, ev.TargetPid, ev.DesiredAccess, name))

                if now - last_report >= 2.0:
                    last_report = now
                    ranked = []

                    for pid, dq in list(history.items()):
                        while dq and (now - dq[0][0]) > window_sec:
                            dq.popleft()
                        if not dq:
                            del history[pid]
                            continue

                        n = len(dq)
                        rate = n / window_sec
                        sens_hits = sum(1 for _, _, acc, _ in dq if (acc & SENSITIVE_MASK))
                        sens_ratio = sens_hits / n

                        targets = defaultdict(int)
                        for _, t_pid, _, _ in dq:
                            targets[t_pid] += 1
                        entropy = shannon_entropy(targets)

                        raw_score = math.log2(1.0 + rate) * (1.0 + 2.0 * sens_ratio) * (1.0 + entropy)
                        ewma = alpha * raw_score + (1.0 - alpha) * ewma_scores[pid]
                        ewma_scores[pid] = ewma

                        proc_name = dq[-1][3]
                        ranked.append((ewma, pid, proc_name, rate, sens_ratio, entropy))

                    ranked.sort(reverse=True)
                    for score, pid, name, rate, sens_ratio, entropy in ranked[:5]:
                        flag = "ANOMALI (TARAMA)" if (score > 15.0 and rate >= 10.0 and sens_ratio > 0.4 and entropy >= 3.5) else "Normal"
                        print(f"{pid:<7} {name:<16} {rate:<9.2f} {sens_ratio:<9.2f} {entropy:<9.2f} {score:<8.2f} {flag}")
                    if ranked:
                        print("-" * 74)

                time.sleep(0.2)
        except KeyboardInterrupt:
            print("\n[+] Izleme sonlandirildi. Veriler 'telemetry_events.csv' dosyasina kaydedildi.")
        finally:
            kernel32.CloseHandle(handle)


if __name__ == "__main__":
    main()
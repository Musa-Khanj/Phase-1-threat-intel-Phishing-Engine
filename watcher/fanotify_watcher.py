"""
watcher/fanotify_watcher.py
----------------------------
Real-time file monitoring using Linux's fanotify API -- the same
kernel-sanctioned interface real on-access antivirus scanners use
(e.g. ClamAV's clamonacc). No custom kernel driver: fanotify is a
documented syscall pair (fanotify_init/fanotify_mark) that's been in
the mainline kernel since 2.6.37.

What it does: watches a directory, and the moment a file finishes
being written (FAN_CLOSE_WRITE -- i.e. some process just closed it
after writing), runs the matching Phase 1 analyzer against it:
  - looks like an image (by extension)      -> file_inspector
  - looks like a Windows PE  (by extension)  -> exe_static_analysis
  - anything else                            -> SHA-256 hash only

Results are POSTed to the REST API (api/app.py) if configured, so they
show up in the dashboard right alongside manually-submitted findings.
Falls back to printing to stdout if no API is configured.

REQUIRES ROOT (fanotify_init needs CAP_SYS_ADMIN). This is a kernel
property of fanotify itself, not something this script can work around.

Usage:
    sudo python3 watcher/fanotify_watcher.py /home/kali/Downloads
    sudo python3 watcher/fanotify_watcher.py /home/kali/Downloads \\
        --api-url http://localhost:8000 --api-key supersecret1
"""

import argparse
import ctypes
import ctypes.util
import os
import struct
import sys
import time

THIS_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(THIS_DIR)
sys.path.insert(0, PROJECT_ROOT)

import file_inspector
import exe_static_analysis


# --- fanotify constants (from linux/fanotify.h -- stable kernel ABI) -------

FAN_CLOEXEC = 0x00000001
FAN_CLASS_NOTIF = 0x00000000
FAN_CLOSE_WRITE = 0x00000008
FAN_EVENT_ON_CHILD = 0x08000000
FAN_MARK_ADD = 0x00000001
FAN_MARK_ONLYDIR = 0x00000008

O_RDONLY = 0
O_LARGEFILE = 0o0100000

# struct fanotify_event_metadata is a fixed 24-byte layout:
#   __u32 event_len; __u8 vers; __u8 reserved; __u16 metadata_len;
#   __u64 mask; __s32 fd; __s32 pid;
_EVENT_FMT = "IBBHqii"
_EVENT_SIZE = struct.calcsize(_EVENT_FMT)

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tiff", ".webp"}
PE_EXTENSIONS = {".exe", ".dll", ".sys", ".scr", ".com"}


class FanotifyError(OSError):
    pass


def _libc():
    name = ctypes.util.find_library("c") or "libc.so.6"
    return ctypes.CDLL(name, use_errno=True)


def fanotify_init(flags: int, event_f_flags: int) -> int:
    libc = _libc()
    fd = libc.fanotify_init(ctypes.c_uint(flags), ctypes.c_uint(event_f_flags))
    if fd < 0:
        errno = ctypes.get_errno()
        raise FanotifyError(
            errno, os.strerror(errno),
            "fanotify_init failed -- this almost always means you're not "
            "running as root. fanotify_init() requires CAP_SYS_ADMIN. "
            "Re-run with sudo."
        )
    return fd


def fanotify_mark(fan_fd: int, flags: int, mask: int, dirfd: int, pathname: bytes) -> None:
    libc = _libc()
    ret = libc.fanotify_mark(
        ctypes.c_int(fan_fd), ctypes.c_uint(flags), ctypes.c_uint64(mask),
        ctypes.c_int(dirfd), ctypes.c_char_p(pathname),
    )
    if ret < 0:
        errno = ctypes.get_errno()
        raise FanotifyError(errno, os.strerror(errno), "fanotify_mark failed")


AT_FDCWD = -100


def _classify_and_analyze(path: str) -> dict:
    """Run the right Phase 1 analyzer based on file extension. Always
    falls back to a hash-only result for unrecognized types -- every
    watched file gets *something* recorded, never silently skipped."""
    ext = os.path.splitext(path)[1].lower()

    if ext in IMAGE_EXTENSIONS:
        result = file_inspector.inspect_image(path)
        risk_score = result.stego_suspicion_score * 100
        return {
            "kind": "image",
            "sha256": result.sha256,
            "risk_score": risk_score,
            "detail": {
                "exif_findings": result.exif_findings,
                "stego_suspicion_score": result.stego_suspicion_score,
                "stego_note": result.stego_note,
            },
        }

    if ext in PE_EXTENSIONS:
        result = exe_static_analysis.analyze_pe(path)
        return {
            "kind": "exe",
            "sha256": result.sha256,
            "risk_score": result.risk_score,
            "detail": {
                "is_valid_pe": result.is_valid_pe,
                "findings": result.findings,
                "error": result.error,
            },
        }

    # Unknown type -- at minimum, hash it so it's recorded and can be
    # checked against blocklists / submitted manually later.
    sha256 = file_inspector.sha256_of_file(path)
    return {"kind": "other", "sha256": sha256, "risk_score": 0.0, "detail": {}}


def _report(path: str, analysis: dict, api_url: str, api_key: str) -> None:
    classification = (
        "HIGH" if analysis["risk_score"] >= 40
        else "MEDIUM" if analysis["risk_score"] >= 10
        else "CLEAN"
    )
    line = f"[{time.strftime('%H:%M:%S')}] {classification:6s} {analysis['kind']:6s} {path}  (score={analysis['risk_score']:.1f})"
    print(line)

    if not api_url:
        return

    try:
        import requests
        endpoint = f"{api_url.rstrip('/')}/api/v1/{analysis['kind'] if analysis['kind'] in ('image', 'exe') else 'image'}"
        # 'other' kind has no dedicated endpoint in Phase 2 yet -- log locally only.
        if analysis["kind"] not in ("image", "exe"):
            return
        with open(path, "rb") as f:
            files = {"file": (os.path.basename(path), f)}
            headers = {"X-API-Key": api_key} if api_key else {}
            resp = requests.post(endpoint, files=files, headers=headers, timeout=15)
        if resp.status_code >= 400:
            print(f"    -> API reported error {resp.status_code}: {resp.text[:200]}")
    except Exception as e:
        print(f"    -> Could not reach API ({api_url}): {e}")


def watch(directory: str, api_url: str = "", api_key: str = "") -> None:
    if os.geteuid() != 0:
        print(
            "WARNING: not running as root. fanotify_init() will fail with "
            "EPERM. Re-run with: sudo python3 watcher/fanotify_watcher.py ...",
            file=sys.stderr,
        )

    fan_fd = fanotify_init(FAN_CLOEXEC | FAN_CLASS_NOTIF, O_RDONLY | O_LARGEFILE)
    mask = FAN_CLOSE_WRITE | FAN_EVENT_ON_CHILD
    fanotify_mark(fan_fd, FAN_MARK_ADD, mask, AT_FDCWD, directory.encode())

    print(f"Watching {directory} for newly-written files (Ctrl+C to stop)...")
    print(f"API target: {api_url or '(none -- printing locally only)'}")

    try:
        while True:
            buf = os.read(fan_fd, 4096)
            offset = 0
            while offset + _EVENT_SIZE <= len(buf):
                event_len, vers, _reserved, _metadata_len, _mask, event_fd, _pid = struct.unpack_from(
                    _EVENT_FMT, buf, offset
                )
                if event_fd >= 0:
                    try:
                        path = os.readlink(f"/proc/self/fd/{event_fd}")
                        analysis = _classify_and_analyze(path)
                        _report(path, analysis, api_url, api_key)
                    except FileNotFoundError:
                        pass  # file was already deleted/moved before we could read it
                    except Exception as e:
                        print(f"    -> Error analyzing fd {event_fd}: {e}")
                    finally:
                        os.close(event_fd)
                offset += event_len
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        os.close(fan_fd)


def main():
    parser = argparse.ArgumentParser(
        description="Real-time file watcher using fanotify -- analyzes files "
                     "the moment they finish being written to a directory."
    )
    parser.add_argument("directory", help="Directory to watch (e.g. ~/Downloads)")
    parser.add_argument("--api-url", default=os.environ.get("THREAT_INTEL_API_URL", ""),
                         help="Base URL of the REST API to report findings to (optional)")
    parser.add_argument("--api-key", default=os.environ.get("THREAT_INTEL_API_KEY", ""),
                         help="API key for the REST API (optional)")
    args = parser.parse_args()

    directory = os.path.abspath(os.path.expanduser(args.directory))
    if not os.path.isdir(directory):
        parser.error(f"{directory} is not a directory")

    watch(directory, api_url=args.api_url, api_key=args.api_key)


if __name__ == "__main__":
    main()

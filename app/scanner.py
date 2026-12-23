import socket
import struct
from typing import Tuple

# Standard EICAR antivirus test signature
EICAR_SIGNATURE = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

# Dangerous magic bytes (Windows PE/EXE, ELF binaries)
DANGEROUS_HEADERS = (
    b"MZ",        # DOS/Windows Executable
    b"\x7fELF",   # Linux Executable
)


def scan_file_bytes(data: bytes, filename: str) -> Tuple[bool, str]:
    """
    Scans uploaded file bytes before encryption/storage.
    1. Attempts local ClamAV daemon (clamd on 127.0.0.1:3310).
    2. Falls back to built-in EICAR + executable magic-byte scanner if ClamAV is not running.
    Returns (is_clean, message).
    """
    # 1. Try ClamAV daemon if available
    try:
        with socket.create_connection(("127.0.0.1", 3310), timeout=1.5) as sock:
            sock.sendall(b"zINSTREAM\0")
            sock.sendall(struct.pack("!I", len(data)) + data)
            sock.sendall(struct.pack("!I", 0))
            response = sock.recv(1024).decode("utf-8", errors="ignore").strip("\0\n ")
            if "FOUND" in response:
                return False, f"ClamAV detected malware: {response}"
            if "OK" in response:
                return True, "Clean (ClamAV verified)"
    except (OSError, socket.timeout):
        pass  # ClamAV daemon not running; run built-in scanner

    # 2. Built-in signature & magic-byte heuristic check
    if EICAR_SIGNATURE in data:
        return False, "Malware detected: EICAR-Test-Signature"

    for header in DANGEROUS_HEADERS:
        if data.startswith(header):
            return False, "Blocked: Embedded executable binary header detected"

    return True, "Clean (Heuristic verified)"

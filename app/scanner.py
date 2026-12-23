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
    Checks known signatures, then requires ClamAV to verify uploads.
    Returns (is_clean, message); scanner failures reject the upload.
    """
    if EICAR_SIGNATURE in data:
        return False, "Malware detected: EICAR-Test-Signature"

    for header in DANGEROUS_HEADERS:
        if data.startswith(header):
            return False, "Blocked: Embedded executable binary header detected"

    try:
        with socket.create_connection(("127.0.0.1", 3310), timeout=1.5) as sock:
            sock.sendall(b"zINSTREAM\0")
            sock.sendall(struct.pack("!I", len(data)) + data)
            sock.sendall(struct.pack("!I", 0))
            response = sock.recv(1024).decode("utf-8", errors="ignore").strip("\0\n ")
            if "FOUND" in response:
                return False, f"ClamAV detected malware: {response}"
            if response.endswith(": OK"):
                return True, "Clean (ClamAV verified)"
    except (OSError, socket.timeout):
        return False, "ClamAV is unavailable; upload rejected."

    return False, "ClamAV returned an inconclusive result; upload rejected."

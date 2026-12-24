import logging
import re

LOG_FORMATTER = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")


class SensitiveDataFilter(logging.Filter):
    PATTERNS = [
        re.compile(r"(Bearer\s+)[A-Za-z0-9_\-\.]+", re.IGNORECASE),
        re.compile(r"(gho_|ghp_)[A-Za-z0-9_]+"),
        re.compile(r"(password['\"]?\s*[:=]\s*['\"]?)[^'\"\s]+", re.IGNORECASE),
    ]

    def filter(self, record):
        msg = record.getMessage()
        for pattern in self.PATTERNS:
            msg = pattern.sub(r"\1[REDACTED]", msg)
        record.msg = msg
        record.args = ()
        return True

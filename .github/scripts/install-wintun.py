"""Stage the official Wintun runtime and its license for the Windows client."""

import hashlib
from io import BytesIO
from pathlib import Path
import sys
from urllib.request import urlopen
from zipfile import ZipFile


URL = "https://www.wintun.net/builds/wintun-0.14.1.zip"
SHA256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"


def install(arch, directory):
    with urlopen(URL, timeout=30) as response:
        data = response.read()
    if hashlib.sha256(data).hexdigest() != SHA256:
        sys.exit("Wintun archive checksum mismatch")
    with ZipFile(BytesIO(data)) as archive:
        dll = archive.read(f"wintun/bin/{arch}/wintun.dll")
        (directory / "WINTUN-LICENSE.txt").write_bytes(archive.read("wintun/LICENSE.txt"))
        (directory / "wintun.dll").write_bytes(dll)


if __name__ == "__main__":
    install(sys.argv[1], Path(sys.argv[2]))

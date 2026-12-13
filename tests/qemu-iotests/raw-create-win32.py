#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later

import subprocess
import sys
import tempfile
from pathlib import Path


def main() -> None:
    qemu_img = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        image = root / 'disk.raw'
        create = [qemu_img, 'create', '-q', '-f', 'raw']

        subprocess.run([*create, image, '513'], check=True)
        if image.stat().st_size != 1024:
            sys.exit(f'Expected 1024 bytes, got {image.stat().st_size}')

        # Exercise a real EOF error with a sector-aligned size beyond the
        # maximum file length on Windows filesystems.
        for target in (root / 'missing.raw', image):
            result = subprocess.run([*create, target, str(2**63 - 512)],
                                    capture_output=True)
            if result.returncode == 0:
                sys.exit(f'Oversized create succeeded for {target.name}')
            if b'Could not set end of file' not in result.stderr:
                sys.exit(f'Unexpected create error: {result.stderr!r}')


if __name__ == '__main__':
    main()

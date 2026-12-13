"""Compute the rigtool source stamp documented in ../rigtool/build.rs."""

import hashlib
from pathlib import Path
import sys


def source_files(directory):
    for path in directory.iterdir():
        if path.is_symlink():
            continue
        if path.is_dir() and path.name != 'target':
            yield from source_files(path)
        elif path.is_file():
            yield path


def rigtool_tree_sha(root):
    files = ['Cargo.toml', 'Cargo.lock', 'build.rs']
    files.extend(path.relative_to(root).as_posix() for path in source_files(root / 'src'))
    stamp = hashlib.sha256()
    for rel in sorted(files):
        contents = (root / rel).read_bytes().replace(b'\r\n', b'\n')
        digest = hashlib.sha256(contents).hexdigest()
        stamp.update(f'{digest}  {rel}\n'.encode('utf-8'))
    return stamp.hexdigest()


if __name__ == '__main__':
    print(rigtool_tree_sha(Path(sys.argv[1])))

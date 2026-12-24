import os
import stat

SKIP_DIRS = {
    ".git", "node_modules", "venv", ".venv", "__pycache__", ".tox", ".mypy_cache",
}
MAX_SIZE = 1_000_000  # 1 Mo
MAX_LOCK_SIZE = 30_000_000


def walk(root, base):
    """Yield (absolute path, path relative to base) of regular files under root.

    Symbolic links (files and directories) are never followed.
    """
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d))
        )
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                continue
            yield full, os.path.relpath(full, base).replace(os.sep, "/")


def read_text(full, max_size=MAX_SIZE):
    """Return the text of a file, or None if it is too big, not regular or binary.

    Raises OSError if the file cannot be read. Bad encodings are replaced, not fatal.
    """
    info = os.lstat(full)
    if not stat.S_ISREG(info.st_mode) or info.st_size > max_size:
        return None
    fd = os.open(full, os.O_RDONLY | os.O_NOFOLLOW)  # refuses a link swapped in after the walk
    with os.fdopen(fd, "rb") as handle:
        data = handle.read(max_size + 1)
    if len(data) > max_size or b"\0" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")

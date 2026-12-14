"""Map producer paths to project names without accessing the producer's filesystem."""

from pathlib import PurePosixPath
import re


def relative_file(filename, directory=""):
    """Accept a relative name or an absolute path under the recorded compilation directory."""
    if not isinstance(filename, str) or not filename or ".." in filename:
        return None
    path = PurePosixPath(filename)
    if path.is_absolute():
        root = PurePosixPath(directory)
        if not root.is_absolute() or ".." in root.parts or not path.is_relative_to(root):
            return None
        path = path.relative_to(root)
    # The same name must be safe in a quoted include, CMake and a portable archive.
    if (not path.parts or len(path.parts) > 32 or len(str(path)) > 512
            or any(p.endswith(".") or not re.fullmatch(r"[\w+-][\w.+-]{0,179}", p, re.ASCII)
                   for p in path.parts)):
        return None
    return str(path)


def header_origin(path, lines, kind):
    """A declaration location describes the fragment, never the entire original file."""
    result = dict(kind=kind)
    if path:
        result["path"] = path
        known = [n for n in lines if type(n) is int and n > 0]
        if known:
            result.update(firstLine=min(known), lastLine=max(known))
    return result


class Names:
    """Allocate distinct files even on case-insensitive hosts and across translation units."""

    def __init__(self):
        self.files = set()
        self.directories = set()
        self.last_part = {}
        self.initializer_names = set()

    def reserve(self, name, *, avoid=()):
        path = PurePosixPath(name)
        folder = PurePosixPath()
        for part in path.parts[:-1]:
            directory = folder / part
            index = 1
            while str(directory).casefold() in self.files:
                index += 1
                directory = folder / f"{part}.part{index}"
            self.directories.add(str(directory).casefold())
            folder = directory
        target = folder / path.name
        key = str(target).casefold()
        index = self.last_part.get(key, 1)
        while (str(target).casefold() in self.files or str(target).casefold() in self.directories
               or target.name.casefold() in avoid):
            index += 1
            target = folder / f"{path.stem}.part{index}{path.suffix}"
        self.last_part[key] = index
        self.files.add(str(target).casefold())
        return str(target)

    def header(self, origin, fallback):
        # Isolate producer-controlled names from target headers on the -Iinclude search path.
        path = relative_file(origin.get("path"))
        if path and path.endswith((".h", ".hpp", ".hh", ".hxx", ".inc", ".inl", ".tpp")):
            suffix = "" if path.endswith((".h", ".hpp")) else ".hpp"
            name = "include/project/" + path + suffix
        else:
            name = "include/generated/" + fallback
        # Requests.check reserves shared inline providers by basename. Don't
        # accidentally block a legitimate initializer from another directory.
        if origin["kind"] == "inline":
            return self.reserve(name, avoid=self.initializer_names)
        name = self.reserve(name)
        self.initializer_names.add(PurePosixPath(name).name.casefold())
        return name

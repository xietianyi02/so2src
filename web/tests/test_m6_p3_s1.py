"""S1 uses local synthetic ELF and isolated Git/SQLite fixtures only."""

import gzip
import shutil
import sqlite3
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from zipfile import ZipFile

from elftools.elf.elffile import ELFFile

WEB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB / "evals"))
import seal_blind as seal
import toolchains


class Holdout(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.pool = self.root / "pool"
        self.pool.mkdir()
        self.repo = self.root / "repo"
        self.ws = self.root / "workbench"
        for folder in (
            self.repo / "results",
            self.repo / "web/evals",
            self.ws / "inputs",
            self.ws / "evals",
            self.ws / "runs",
        ):
            folder.mkdir(parents=True)
        self.db = sqlite3.connect(self.ws / "workspace.sqlite")
        self.addCleanup(self.db.close)
        for table in ("jobs", "imports"):
            self.db.execute("CREATE TABLE " + table + "(id TEXT, name TEXT)")
        self.db.commit()

    def build(self, name, number=0, deps=(), *, soname=None, cpp=True, version="10.0.0"):
        source = self.root / "test.cpp"
        source.write_text(
            f'__attribute__((section(".comment"), used)) static const char stamp[] = '
            f'"clang version {version}\\0Linker: LLD 10.0.0";\n'
            + ("" if cpp else 'extern "C" ')
            + f"int unique() {{return {number};}}\n"
        )
        subprocess.run(
            [toolchains.host_clang(), "--target=x86_64-linux-gnu", "-fPIC", "-c", source, "-o", "test.o"],
            cwd=self.root,
            check=True,
        )
        path = self.pool / name
        subprocess.run(
            [
                toolchains.ZIG,
                "ld.lld",
                "-shared",
                "-soname",
                soname or name,
                "test.o",
                "--no-as-needed",
                *deps,
                "-o",
                path,
            ],
            cwd=self.root,
            check=True,
        )
        return path

    def git(self, *args):
        subprocess.run(
            ["git", "-c", "user.name=S1", "-c", "user.email=test@example.org", *args],
            cwd=self.repo,
            check=True,
            capture_output=True,
        )

    def test_reproducible_and_independent(self):
        a = self.build("a.so")
        b = self.build("b.so", deps=[a])
        c = self.build("c.so", deps=[b])
        self.build("d.so")
        self.build("e.so")
        self.build("f.so", cpp=False)
        self.build("g.so", version="10.0.01")
        shutil.copyfile(a, self.pool / "copy.so")
        eligible = seal.eligible(self.pool, [], seal.History())
        self.assertEqual(len(eligible), 5)
        self.assertIn(seal.digest(a), eligible[seal.digest(c)].closure)
        for seed in range(10):
            salt = bytes([seed]) * 32
            first = seal.sample(eligible, salt)
            self.assertEqual(first, seal.sample(dict(reversed(list(eligible.items()))), salt))
            self.assertEqual(len(set(first) & {seal.digest(p) for p in (a, b, c)}), 1)
        with self.assertRaises(ValueError):
            seal.sample(eligible, salt, 4)

    def test_ambiguous_dependency_and_escape(self):
        shared = self.build("provider.so")
        self.build("client.so", deps=[shared])
        other = self.root / "other"
        other.mkdir()
        shutil.copyfile(shared, other / shared.name)
        self.assertEqual(len(seal.eligible(self.pool, [other], seal.History())), 1)
        shared.unlink()
        shared.symlink_to(other / shared.name)
        self.assertEqual(seal.eligible(self.pool, [], seal.History()), {})

    def test_historical_names_bytes_aliases_sqlite_and_archives(self):
        self.git("init")
        renamed = self.build("renamed.so")
        shutil.copyfile(renamed, self.repo / "opaque.bin")
        (self.repo / "same.so").write_bytes(b"old content")
        self.build("same.so")
        self.build("other.so", soname="same.so")
        (self.repo / "note").write_text("prior reference: oldalias.so")
        self.build("new.so")
        (self.pool / "oldalias.so").symlink_to("new.so")
        self.git("add", ".")
        self.git("commit", "-m", "past")
        self.git("rm", "opaque.bin", "same.so", "note")
        self.git("commit", "-m", "removed")
        archived = self.build("archive.so")
        with ZipFile(self.repo / "results/out.zip", "w") as z:
            z.writestr("nested.gz", gzip.compress(archived.read_bytes()))
        imported = self.build("import.so")
        self.db.execute("INSERT INTO imports VALUES (?,?)", ("input-" + seal.digest(imported), "new-name"))
        self.db.execute("INSERT INTO jobs VALUES (?,?)", ("1", "job.so"))
        self.db.commit()
        self.build("job.so")
        self.build("kept.so")
        seen = seal.history(self.repo, self.ws)
        self.assertIn(seal.digest(renamed), seen.hashes)
        self.assertIn(seal.digest(archived), seen.hashes)
        self.assertEqual([c.source.name for c in seal.eligible(self.pool, [], seen).values()], ["kept.so"])

    def test_cycle_cannot_supply_two_holdouts(self):
        a = self.build("cycle-a.so")
        b = self.build("cycle-b.so", deps=[a])
        self.build(a.name, deps=[b])
        self.assertEqual(seal.eligible(self.pool, [], seal.History()), {})

    def test_rejects_second_seal_before_pool_access(self):
        public = self.root / "public"
        public.mkdir()
        (public / "protocol.json").write_text('{"referenceCommit": "HEAD"}')
        (public / "seal.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "fresh destinations"):
            seal.seal(public, self.root / "private", self.ws, [])

    def test_prior_commitment_reused_without_opening_private_elf(self):
        self.git("init")
        self.git("commit", "--allow-empty", "-m", "base")
        system = self.root / "system"
        for name in ("vast/lib", "usr/lib64", "lib64"):
            (system / name).mkdir(parents=True)
        self.pool = system / "vast/lib"
        for i in range(5):
            self.build(f"sample{i}.so", i)
        self.enterContext(patch.object(seal, "REPO", self.repo))
        self.enterContext(patch.object(seal, "environment", return_value={}))
        self.enterContext(patch.object(seal.target_paths, "sysroot", return_value=system))
        first = self.repo / "results/first"
        second = self.repo / "results/second"
        old = self.root / "private"
        audit = self.root / "audit"
        first.mkdir()
        second.mkdir()
        spec = {"referenceCommit": "HEAD", "population": {"count": 3}}
        seal.write_new(first / "protocol.json", spec)
        seal.seal(first, old, self.ws, [])
        lock = seal.read(first / "seal.json")
        spec["priorSeal"] = {k: lock[k] for k in ("protocolSha256", "manifestSha256", "eligible", "count")}
        seal.write_new(second / "protocol.json", spec)
        original_open = Path.open

        def guarded(path, *args, **kwargs):
            if path.is_relative_to(old):
                self.assertEqual(path, old / "manifest.json")
            return original_open(path, *args, **kwargs)

        with patch.object(Path, "open", guarded):
            seal.seal(second, audit, self.ws, [], old)
            with patch.object(seal, "eligible", side_effect=AssertionError("pool access during check")):
                seal.check(second, audit, old)
                (second / "protocol.json").write_text("{}")
                with self.assertRaisesRegex(ValueError, "drift"):
                    seal.check(second, audit, old)
        for folder in (old, audit):
            folder.chmod(0o700)
            for child in folder.rglob("*"):
                if child.is_dir():
                    child.chmod(0o700)

    def test_metadata_never_constructs_unrelated_sections(self):
        path = self.build("metadata.so")
        original = ELFFile._make_section

        def guarded(elf, header):
            name = elf._get_section_name(header)
            self.assertIn(
                name, {".shstrtab", ".strtab", ".dynstr", ".comment", ".dynamic", ".symtab", ".dynsym"}
            )
            return original(elf, header)

        with patch.object(ELFFile, "_make_section", guarded), path.open("rb") as fp:
            self.assertTrue(seal.metadata(fp, True).cpp)

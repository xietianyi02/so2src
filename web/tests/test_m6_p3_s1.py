"""S1 uses local synthetic ELF and isolated Git/SQLite fixtures only."""

import gzip
import os
import shutil
import sqlite3
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch
from zipfile import ZipFile

from elftools.elf.elffile import ELFFile

WEB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(WEB / "evals"))
import coldstart_blockers as cb
import dependency_graph
import elf_verify
import project_layout
import seal_blind as seal
import toolchains
from forensics import dwarf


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


class Blockers(unittest.TestCase):
    def test_initializer_only_and_pending_veto_zero_missing_definitions(self):
        link = {"firstNonPlaceholderLink": {"turn": 1}}
        self.assertEqual(cb.link_state({}, {}, 0, True), "initializer-only-fallback")
        self.assertEqual(cb.link_state(link, {}, 0, True), "initializer-only-fallback")
        self.assertEqual(cb.link_state({}, {}, 0, False), "incomplete")
        self.assertEqual(cb.link_state(link, {"func:f": {}}, 0, False), "incomplete")
        self.assertEqual(cb.link_state(link, {}, None, False), "incomplete")
        self.assertEqual(cb.link_state(link, {}, 0, False), "non-placeholder-link")

    def synthetic(self, source):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.enterContext(
            patch.dict(
                os.environ,
                SO2SRC_SYSROOT=str(root),
                SO2SRC_LIBDIR=str(root),
                SO2SRC_LIBRARY_DIR=str(root),
                SO2SRC_SOURCE_MODE="evidence",
            )
        )
        (root / "unit.cpp").write_text(source)
        path = root / "example.so"
        subprocess.run(
            [
                toolchains.host_clang(),
                "--target=x86_64-linux-gnu",
                "-fPIC",
                "-O1",
                "-g",
                "-gdwarf-5",
                "-fstandalone-debug",
                "-c",
                "unit.cpp",
                "-o",
                "unit.o",
            ],
            cwd=root,
            check=True,
        )
        subprocess.run([toolchains.ZIG, "ld.lld", "-shared", "unit.o", "-o", path], cwd=root, check=True)
        info = elf_verify.inspect(path)
        (tu,) = info["translationUnits"]
        profile = dict(toolchains.HOST, language="c++")
        # Reproduce the historical generator used by the immutable S1 ledger.
        # The current target channel is exercised separately by the S2 fixtures.
        with patch("forensics.cpp_declarations.Interface", return_value=None):
            manifest = project_layout.target_layout([tu], path, profile)[tu["source"]]
        graph = dependency_graph.build(path, info, profile=profile)
        job = SimpleNamespace(info=info, profile=profile, graph=graph)
        index, verified, proof = cb.probe(job, tu, manifest["types"])
        self.assertTrue(proof["syntax"] and proof["indexed"] and proof["abi"])
        fp = self.enterContext(path.open("rb"))
        di = ELFFile(fp).get_dwarf_info(follow_links=False)
        layouts = cb.RecordedLayouts(di.get_CU_at(tu["cuOffset"]), profile, manifest)
        result = {}
        for n in graph["entities"].values():
            if not n.get("memberOf"):
                continue
            decl = list(dwarf.chain(di.get_DIE_from_refaddr(n["signatureRef"]["die"])))[-1]
            args = n, decl, layouts, index
            detail = "unresolved-member-declaration"
            kind, issues, proof = cb.member(*args, verified, detail)
            result[dwarf.spelling(decl)] = kind, issues, proof
            if kind == cb.BODY:
                self.assertEqual(cb.member(*args, set(), detail)[0], "skeleton-unverified")
                self.assertEqual(
                    cb.member(n, decl, layouts, None, verified, detail)[0], "skeleton-unverified"
                )
        return result

    def test_closed_record_vs_verified_offline_body_invariant(self):
        for alias, name, noise in [
            ("int", "arg", ""),
            ("Integer", "arg", ""),
            ("int", "other", ""),
            ("int", "arg", "int spare;"),
        ]:
            with self.subTest(alias=alias, name=name, noise=noise):
                result = self.synthetic(f"""
                    using Integer = int;
                    struct Value {{
                        int field;
                        int read({alias}) const;
                        int operator+({alias}) const;
                    }};
                    int Value::read({alias} {name}) const {{ {noise} return field + {name}; }}
                    int Value::operator+({alias} {name}) const {{ {noise} return field - {name}; }}
                """)
                self.assertEqual(result["read"][0], cb.BODY)
                self.assertTrue(result["read"][2]["ownerAbi"])
                self.assertEqual(result["operator+"][0], cb.CLOSED)
                self.assertEqual(result["operator+"][2]["omission"], "operator-or-conversion")

    def test_single_bounded_field_and_base_are_distinct(self):
        result = self.synthetic("""
            template<class T> struct Box { T value; };
            class Container { Box<int> box; int other; public: int read(); };
            int Container::read() { return other; }
            struct Child : Box<int> { int readBase(); };
            int Child::readBase() { return value; }
        """)
        kind, issues, _ = result["read"]
        self.assertEqual(kind, cb.DROPPED)
        self.assertEqual(issues[0]["opaqueSpan"], [0, 4])
        self.assertTrue(issues[0]["private"])
        self.assertEqual(result["readBase"][0], cb.DROPPED)
        self.assertIsNone(result["readBase"][1][0]["opaqueSpan"])
        self.assertEqual(result["readBase"][1][0]["kind"], "base")

    def test_distinct_alias_is_not_a_lifetime_variant(self):
        n = {
            "name": "_ZN1AC1Ev",
            "aliases": ["_ZN1AC2Ev"],
            "signature": {"linkage": "_ZN1AC2Ev", "role": "constructor"},
        }
        entry = {"kind": "CXXConstructorDecl", "symbol": n["name"], "type": "void ()"}
        index = {"functions": {n["name"]: [entry]}}
        self.assertEqual(cb.match_declaration(n, index), "matched")
        n["aliases"].append("_Z5otheri")
        self.assertEqual(cb.match_declaration(n, index), "ambiguous")

    def test_one_root_does_not_unlock_multiply_blocked_caller(self):
        ids = {k: k for k in "abcd"}
        graph = {
            "entities": {"func:" + k: {"key": k} for k in ids},
            "edges": [
                dependency_graph.edge("func:" + a, "func:" + b, "call", "signature", {})
                for a, b in ("ab", "ac", "bd", "cd", "dc")
            ],
        }
        rows = {k: {"id": k, "primary": cb.BODY, "issues": []} for k in ids}
        for k, die in (("a", 1), ("c", 2)):
            rows[k].update(primary=cb.CLOSED, issues=[{"cu": 0, "die": die, "mechanism": "missing"}])
        first, second = cb.group_roots(graph, rows, ids, "T")
        self.assertEqual(first["callers"], ["b", "c"])
        self.assertEqual(first["downstream"], ["b", "c", "d"])
        self.assertEqual(first["soleBlocker"], ["a", "b"])
        self.assertEqual(second["unlockCount"], 0)
        self.assertEqual(rows["d"]["primary"], "upstream-declaration-blocked")


class PublicEvidence(unittest.TestCase):
    def test_commitments_and_inventory_without_private_access(self):
        directory = WEB.parent / "results/m6-p3"
        lock = seal.read(directory / "seal.json")
        protocol = seal.read(directory / "protocol.json")
        self.assertEqual(lock["protocolSha256"], seal.digest(directory / "protocol.json"))
        self.assertEqual(lock["selectorSha256"], seal.digest(Path(seal.__file__)))
        self.assertEqual(lock["base"], protocol["referenceCommit"])
        self.assertEqual(lock["count"], protocol["population"]["count"])
        self.assertEqual(lock["count"], 3)
        for key in ("maxModelCalls", "maxRawTokens"):
            self.assertGreater(protocol["limits"][key], 0)
        self.assertEqual(
            protocol["quality"]["order"][:3],
            ["whole_library_passed", "verified_EXACT_OBJECT_count", "verified_EXACT_OBJECT_union_bytes"],
        )
        data = seal.read(directory / "s1-blockers.json")
        self.assertEqual(data["modelCalls"], 0)
        self.assertEqual(data["freshSha256"], seal.digest(cb.BASELINE / "fresh.json"))
        self.assertEqual(data["inputsSha256"], seal.digest(cb.BASELINE / "inputs.json"))
        self.assertEqual(data["summary"], cb.summarize(data["cases"]))
        self.assertEqual(data["blink"], cb.summarize([c for c in data["cases"] if c["profile"] == "blink"]))
        cases = seal.read(cb.BASELINE / "fresh.json")["cases"]
        for record, original in zip(data["cases"], cases, strict=True):
            self.assertEqual(len({f["id"] for f in record["functions"]}), original["functions"])
            self.assertEqual(record["link"]["pending"], len(original["graph"]["schedule"]["pendingKeys"]))
            self.assertEqual(
                record["link"]["initializerOnlyFallback"], original["graph"]["initializerOnlyFallback"]
            )
            for f in record["functions"]:
                if f["primary"] == cb.BODY:
                    self.assertEqual(f["prototype"], "matched")
                    self.assertTrue(f["ownerAbi"] and f["closed"])
                    self.assertFalse(f["roots"])
                for issue in f["issues"]:
                    self.assertNotIn("opaqueSpan", issue)
        rank = [(-r["unlockCount"], -r["affectedCount"], r["root"]) for r in data["roots"]]
        self.assertEqual(rank, sorted(rank))

#!/usr/bin/env python3
#
# Tests for dumahadaba.py, run them with: python3 -m unittest
# They neither access the network nor any file outside of a temporary directory.
#

import contextlib
import io
import os
import sqlite3
import tempfile
import unittest
from unittest import mock

import requests

import dumahadaba

MD5_A = "a" * 32
MD5_B = "b" * 32
OLD_ROWS = [(MD5_A, "old")]
NEW_ROWS = [(MD5_B, "new")]


def create_database(filename, rows, columns="hash, name"):
    """creates a database, columns without a type accept values of any type"""
    connection = sqlite3.connect(filename)
    connection.execute(f"CREATE TABLE HashDB ({columns})")
    connection.executemany("INSERT INTO HashDB VALUES (?, ?)", rows)
    connection.commit()
    connection.close()


def read_bytes(filename):
    with open(filename, "rb") as f:
        return f.read()


class FakeResponse:
    """the part of requests.Response that the script uses"""

    def __init__(self, content, error=None):
        self.content = content
        self.error = error

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def raise_for_status(self):
        if self.error:
            raise self.error

    def iter_content(self, chunk_size):
        for start in range(0, len(self.content), chunk_size):
            yield self.content[start:start + chunk_size]


class DumahadabaTestCase(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = directory.name
        self.database = self.path("HashDB")
        self.output = self.path("dump.md5")

    def path(self, name):
        return os.path.join(self.directory, name)

    def database_content(self, rows, columns="hash, name"):
        filename = self.path("remote")
        create_database(filename, rows, columns)
        content = read_bytes(filename)
        os.remove(filename)
        return content

    def run_main(self, answers=(), response=None, database=None, output=None):
        """runs the script, returns exit status, standard output and error"""
        argv = ["dumahadaba.py", "-d", database or self.database,
                "-o", output or self.output, "-u", "https://example.invalid/HashDB"]
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch("sys.argv", argv), \
                mock.patch("builtins.input", side_effect=list(answers)), \
                mock.patch("requests.get", return_value=response), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = dumahadaba.main()
        return status, stdout.getvalue(), stderr.getvalue()

    def dump(self, rows):
        """dumps the rows, returns the hash file, standard output and error"""
        create_database(self.database, rows)
        status, stdout, stderr = self.run_main(["n"])
        self.assertEqual(status, 0, stderr)
        return read_bytes(self.output).decode("utf-8"), stdout, stderr


class DumpTest(DumahadabaTestCase):

    def test_format(self):
        dump, stdout, stderr = self.dump([("hash", "name"), (MD5_A.upper(), "Trojan X"), (MD5_B, "Wörm")])
        self.assertEqual(dump, f"{MD5_A}  Trojan X\n{MD5_B}  Wörm\n")
        self.assertIn("2 valid MD5 records have been written", stdout)
        self.assertEqual(stderr, "")

    def test_duplicates_are_merged(self):
        dump, stdout, stderr = self.dump([(MD5_A, "z"), (MD5_A.upper(), "y"), (MD5_A, "z")])
        self.assertEqual(dump, f"{MD5_A}  y | z\n")
        self.assertIn("2 records have been merged", stdout)
        self.assertIn("occurs 3 times", stderr)

    def test_missing_description_is_fixed(self):
        dump, stdout, _ = self.dump([(MD5_A, ""), (MD5_B, None)])
        self.assertEqual(dump, "".join(f"{h}  {dumahadaba.NO_DESCRIPTION}\n" for h in (MD5_A, MD5_B)))
        self.assertIn("2 records have been fixed", stdout)

    def test_invalid_hash_values_are_ignored(self):
        dump, stdout, _ = self.dump([(None, "x"), ("", "x"), ("a" * 40, "x"), ("z" * 32, "x"), (MD5_A, "ok")])
        self.assertEqual(dump, f"{MD5_A}  ok\n")
        self.assertIn("4 invalid records have been ignored", stdout)

    def test_values_that_are_not_text(self):
        dump, stdout, _ = self.dump([(12345, "x"), (b"\x00\xff", "x"), (MD5_A, 42), (MD5_B.encode(), b"blob")])
        self.assertEqual(dump, f"{MD5_A}  42\n{MD5_B}  blob\n")
        self.assertIn("2 invalid records have been ignored", stdout)

    def test_malformed_utf8_does_not_abort_the_dump(self):
        create_database(self.database, [(MD5_B, "ok")])
        connection = sqlite3.connect(self.database)
        connection.execute("INSERT INTO HashDB VALUES (?, CAST(x'ff41' AS TEXT))", (MD5_A,))
        connection.commit()
        connection.close()
        status, _, stderr = self.run_main(["n"])
        self.assertEqual(status, 0, stderr)
        self.assertEqual(read_bytes(self.output).decode("utf-8"), f"{MD5_B}  ok\n{MD5_A}  \ufffdA\n")

    def test_control_characters_become_a_space(self):
        dump, _, stderr = self.dump([
            (MD5_A, "\ta\r\nb\x0bc\x85d\u2028e\x1b[31mf\x00g\n"),
            ("\x1b[2Jevil", "x")])
        self.assertEqual(dump, f"{MD5_A}  a b c d e [31mf g\n")
        self.assertNotIn("\x1b", stderr)


class DownloadTest(DumahadabaTestCase):

    def assert_download_is_rejected(self, response):
        create_database(self.database, OLD_ROWS)
        before = read_bytes(self.database)
        status, _, stderr = self.run_main(["y"], response)
        self.assertEqual(status, 1)
        self.assertIn("Error: The download has failed", stderr)
        self.assertIn("has been left untouched", stderr)
        self.assertEqual(read_bytes(self.database), before)
        self.assertEqual(os.listdir(self.directory), ["HashDB"])

    def test_first_download(self):
        content = self.database_content(NEW_ROWS)
        status, _, stderr = self.run_main(["y"], FakeResponse(content))
        self.assertEqual(status, 0, stderr)
        self.assertEqual(read_bytes(self.database), content)
        self.assertEqual(read_bytes(self.output).decode(), f"{MD5_B}  new\n")

    def test_new_and_same_version(self):
        create_database(self.database, OLD_ROWS)
        response = FakeResponse(self.database_content(NEW_ROWS))
        self.assertIn("This is a new version", self.run_main(["y"], response)[1])
        self.assertIn("This is the same database", self.run_main(["y", "y"], response)[1])

    def test_http_error(self):
        self.assert_download_is_rejected(FakeResponse(b"", requests.HTTPError("404")))

    def test_error_page(self):
        self.assert_download_is_rejected(FakeResponse(b"<html>sorry</html>"))

    def test_database_with_unexpected_columns(self):
        content = self.database_content(NEW_ROWS, columns="md5, description")
        self.assert_download_is_rejected(FakeResponse(content))

    def test_symbolic_link_is_kept(self):
        target = self.path("target")
        create_database(target, OLD_ROWS)
        try:
            os.symlink(target, self.database)
        except (OSError, NotImplementedError):
            self.skipTest("symbolic links are not available")
        content = self.database_content(NEW_ROWS)
        status, _, stderr = self.run_main(["y"], FakeResponse(content))
        self.assertEqual(status, 0, stderr)
        self.assertTrue(os.path.islink(self.database))
        self.assertEqual(read_bytes(target), content)


class ErrorHandlingTest(DumahadabaTestCase):

    def test_output_must_not_be_the_database(self):
        create_database(self.database, OLD_ROWS)
        before = read_bytes(self.database)
        alias = os.path.join(self.directory, ".", "HashDB")
        status, _, stderr = self.run_main(["n", "y"], output=alias)
        self.assertEqual(status, 1)
        self.assertIn("must not be the same file", stderr)
        self.assertEqual(read_bytes(self.database), before)

    def test_output_must_not_be_the_database_that_is_not_there_yet(self):
        response = FakeResponse(self.database_content(NEW_ROWS))
        status, _, stderr = self.run_main(["y", "y"], response, output=self.database)
        self.assertEqual(status, 1)
        self.assertIn("must not be the same file", stderr)
        self.assertFalse(os.path.exists(self.database))

    def test_missing_database(self):
        status, _, stderr = self.run_main(["n"])
        self.assertEqual(status, 1)
        self.assertIn("there is nothing to dump", stderr)
        self.assertEqual(os.listdir(self.directory), [])

    def test_database_is_a_directory(self):
        for answer in ("y", "n"):
            with self.subTest(answer=answer):
                status, _, stderr = self.run_main([answer], database=self.directory)
                self.assertEqual(status, 1)
                self.assertIn("Error: ", stderr)

    def test_output_is_not_writable(self):
        create_database(self.database, OLD_ROWS)
        status, _, stderr = self.run_main(["n"], output=self.path("missing/dump.md5"))
        self.assertEqual(status, 1)
        self.assertIn("has not been written completely", stderr)

    def test_end_of_input(self):
        status, _, stderr = self.run_main([EOFError])
        self.assertEqual(status, 1)
        self.assertIn("There is no input", stderr)

    def test_interrupt(self):
        self.assertEqual(self.run_main([KeyboardInterrupt])[0], 130)


class YesNoTest(unittest.TestCase):

    def test_answers(self):
        for answer, expected in (("", True), ("y", True), ("Y", True), ("y ", True),
                                 ("n", False), ("N", False), (" n", False)):
            with self.subTest(answer=answer), \
                    mock.patch("builtins.input", side_effect=[answer]), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertIs(dumahadaba.yesno("?"), expected)

    def test_asks_again(self):
        with mock.patch("builtins.input", side_effect=["maybe", "n"]) as fake_input, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertIs(dumahadaba.yesno("?"), False)
        self.assertEqual(fake_input.call_count, 2)


if __name__ == "__main__":
    unittest.main()

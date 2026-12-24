"""Parser tests for reqcheck."""

import unittest

from reqcheck.parser import decode_bytes, parse_text

HASH = "a" * 64


class BlanksAndCommentsTests(unittest.TestCase):
    def test_empty_file(self):
        pf = parse_text("")
        self.assertEqual(pf.lines, [])

    def test_only_blank_lines(self):
        pf = parse_text("\n   \n\t\n")
        self.assertEqual(len(pf.lines), 3)
        for line in pf.lines:
            self.assertEqual(line.kind, "blank")

    def test_full_line_comment(self):
        pf = parse_text("# this is a note\n")
        self.assertEqual(pf.lines[0].kind, "comment")

    def test_indented_comment(self):
        pf = parse_text("    # indented\n")
        self.assertEqual(pf.lines[0].kind, "comment")

    def test_bom_stripped(self):
        pf = parse_text("\ufefffoo==1.0\n")
        self.assertEqual(pf.lines[0].kind, "requirement")
        self.assertEqual(pf.lines[0].name, "foo")

    def test_crlf_line_endings(self):
        pf = parse_text("foo==1.0\r\nbar>=2.0\r\n")
        self.assertEqual(len(pf.lines), 2)
        self.assertEqual(pf.lines[0].name, "foo")
        self.assertEqual(pf.lines[1].name, "bar")


class SimpleRequirementTests(unittest.TestCase):
    def test_exact_pin(self):
        pf = parse_text("requests==2.31.0\n")
        line = pf.lines[0]
        self.assertEqual(line.kind, "requirement")
        self.assertEqual(line.name, "requests")
        self.assertEqual(line.raw_name, "requests")
        self.assertEqual(line.version_specs, ["==2.31.0"])

    def test_bare_name(self):
        pf = parse_text("requests\n")
        line = pf.lines[0]
        self.assertEqual(line.kind, "requirement")
        self.assertEqual(line.name, "requests")
        self.assertEqual(line.version_specs, [])

    def test_ge_spec(self):
        pf = parse_text("requests>=2.0\n")
        self.assertEqual(pf.lines[0].version_specs, [">=2.0"])

    def test_compound_spec(self):
        pf = parse_text("requests>=2.0,<3.0\n")
        self.assertEqual(pf.lines[0].version_specs, [">=2.0", "<3.0"])

    def test_arbitrary_equality(self):
        pf = parse_text("foo===1.0-alpha\n")
        self.assertEqual(pf.lines[0].version_specs, ["===1.0-alpha"])

    def test_pep503_canonicalization(self):
        pf = parse_text("Beautiful.Soup_4==4.12\n")
        line = pf.lines[0]
        self.assertEqual(line.raw_name, "Beautiful.Soup_4")
        self.assertEqual(line.name, "beautiful-soup-4")


class ExtrasAndMarkersTests(unittest.TestCase):
    def test_extras(self):
        pf = parse_text("uvicorn[standard]==0.30.0\n")
        line = pf.lines[0]
        self.assertEqual(line.extras, ["standard"])
        self.assertEqual(line.version_specs, ["==0.30.0"])

    def test_multiple_extras(self):
        pf = parse_text("uvicorn[standard,ssl]==0.30.0\n")
        self.assertEqual(pf.lines[0].extras, ["standard", "ssl"])

    def test_pep508_markers(self):
        pf = parse_text('foo==1.0; python_version >= "3.9"\n')
        line = pf.lines[0]
        self.assertEqual(line.name, "foo")
        self.assertEqual(line.version_specs, ["==1.0"])
        self.assertIn("python_version", line.markers)


class HashesTests(unittest.TestCase):
    def test_single_hash(self):
        pf = parse_text("foo==1.0 --hash=sha256:" + "a" * 64 + "\n")
        line = pf.lines[0]
        self.assertEqual(len(line.hashes), 1)
        self.assertTrue(line.hashes[0].startswith("sha256:"))
        self.assertTrue(pf.any_hash_line)

    def test_multiple_hashes(self):
        line_text = (
            "foo==1.0 "
            "--hash=sha256:" + "a" * 64 + " "
            "--hash=sha256:" + "b" * 64 + "\n"
        )
        pf = parse_text(line_text)
        self.assertEqual(len(pf.lines[0].hashes), 2)

    def test_require_hashes_option(self):
        pf = parse_text("--require-hashes\nfoo==1.0\n")
        self.assertTrue(pf.require_hashes)


class InlineCommentTests(unittest.TestCase):
    def test_inline_comment_after_spec(self):
        pf = parse_text("foo==1.0  # pin because\n")
        line = pf.lines[0]
        self.assertEqual(line.kind, "requirement")
        self.assertEqual(line.name, "foo")
        self.assertEqual(line.version_specs, ["==1.0"])

    def test_hash_fragment_in_url_not_treated_as_comment(self):
        pf = parse_text(
            "git+https://example.com/foo/bar.git@" + "a" * 40 + "#egg=bar\n"
        )
        line = pf.lines[0]
        self.assertEqual(line.kind, "requirement")
        self.assertEqual(line.vcs, "git")
        self.assertEqual(line.name, "bar")


class VcsAndUrlTests(unittest.TestCase):
    def test_git_url_with_commit_sha(self):
        sha = "a" * 40
        pf = parse_text(f"git+https://example.com/foo/bar.git@{sha}#egg=bar\n")
        line = pf.lines[0]
        self.assertEqual(line.vcs, "git")
        self.assertEqual(line.vcs_ref, sha)
        self.assertEqual(line.name, "bar")

    def test_git_url_with_branch(self):
        pf = parse_text("git+https://example.com/foo/bar.git@main#egg=bar\n")
        line = pf.lines[0]
        self.assertEqual(line.vcs, "git")
        self.assertEqual(line.vcs_ref, "main")

    def test_url_form_requirement(self):
        pf = parse_text("bar @ https://example.com/bar-1.0.tar.gz\n")
        line = pf.lines[0]
        self.assertEqual(line.kind, "requirement")
        self.assertEqual(line.name, "bar")
        self.assertEqual(line.url, "https://example.com/bar-1.0.tar.gz")

    def test_git_ssh_user_at_host_not_confused_with_ref(self):
        pf = parse_text("git+ssh://git@example.com/foo/bar.git#egg=bar\n")
        line = pf.lines[0]
        self.assertEqual(line.vcs, "git")
        # The user 'git' before host should NOT be extracted as a commit ref.
        # (In this URL there is no '@' after the first '/', so ref is None.)
        self.assertIsNone(line.vcs_ref)


class OptionLineTests(unittest.TestCase):
    def test_index_url(self):
        pf = parse_text("--index-url https://pypi.example.com/simple\n")
        line = pf.lines[0]
        self.assertEqual(line.kind, "option")
        self.assertEqual(line.option, "--index-url")
        self.assertEqual(line.option_value, "https://pypi.example.com/simple")

    def test_index_url_equals_form(self):
        pf = parse_text("--index-url=https://pypi.example.com/simple\n")
        line = pf.lines[0]
        self.assertEqual(line.option, "--index-url")
        self.assertEqual(line.option_value, "https://pypi.example.com/simple")

    def test_extra_index_url(self):
        pf = parse_text("--extra-index-url https://internal.example.com/py\n")
        self.assertEqual(pf.lines[0].option, "--extra-index-url")

    def test_trusted_host(self):
        pf = parse_text("--trusted-host internal.example.com\n")
        self.assertEqual(pf.lines[0].option, "--trusted-host")

    def test_include_line(self):
        pf = parse_text("-r other.txt\n")
        line = pf.lines[0]
        self.assertEqual(line.kind, "include")
        self.assertEqual(line.option, "-r")
        self.assertEqual(line.option_value, "other.txt")

    def test_constraint_line(self):
        pf = parse_text("-c constraints.txt\n")
        line = pf.lines[0]
        self.assertEqual(line.kind, "include")
        self.assertEqual(line.option, "-c")

    def test_editable_git_url(self):
        pf = parse_text("-e git+https://example.com/foo/bar.git#egg=bar\n")
        line = pf.lines[0]
        self.assertEqual(line.kind, "editable")
        self.assertEqual(line.vcs, "git")
        self.assertEqual(line.name, "bar")

    def test_editable_local_path(self):
        pf = parse_text("-e ./local-package\n")
        line = pf.lines[0]
        self.assertEqual(line.kind, "editable")
        self.assertIsNone(line.vcs)
        self.assertEqual(line.url, "./local-package")


class InvalidSyntaxTests(unittest.TestCase):
    def test_leading_bracket_is_invalid(self):
        pf = parse_text("[nonsense]\n")
        self.assertEqual(pf.lines[0].kind, "invalid")

    def test_junk_after_spec_is_invalid(self):
        pf = parse_text("foo==1.0 garbage\n")
        # 'garbage' after a valid spec should trip trailing-tokens error
        self.assertEqual(pf.lines[0].kind, "invalid")


class ContinuedLineTests(unittest.TestCase):
    def _lines(self, text):
        return [
            (line.kind, line.name, line.location.line)
            for line in parse_text(text).lines
        ]

    def test_joined_line_is_located_at_its_first_physical_line(self):
        text = "foo==1.0 \\\n    --hash=sha256:" + HASH + "\nbar==2.0\n"
        self.assertEqual(
            self._lines(text), [("requirement", "foo", 1), ("requirement", "bar", 3)]
        )
        self.assertEqual(parse_text(text).lines[0].hashes, ["sha256:" + HASH])

    def test_several_hashes_and_crlf(self):
        text = (
            "foo==1.0 \\\r\n    --hash=sha256:" + HASH + " \\\r\n"
            "    --hash=sha256:" + "b" * 64 + "\r\n"
        )
        lines = parse_text(text).lines
        self.assertEqual(len(lines), 1)
        self.assertEqual(len(lines[0].hashes), 2)

    def test_comment_line_ends_the_continuation(self):
        self.assertEqual(
            self._lines("foo==1.0 \\\n# note \\\nbar==2.0\n"),
            [("requirement", "foo", 1), ("requirement", "bar", 3)],
        )

    def test_backslash_on_the_last_line(self):
        self.assertEqual(self._lines("foo==1.0 \\"), [("requirement", "foo", 1)])


class PipFormTests(unittest.TestCase):
    """The forms that pip accepts, as listed in the README."""

    def _one(self, text):
        lines = parse_text(text + "\n").lines
        self.assertEqual(len(lines), 1, lines)
        return lines[0]

    def test_version_in_parentheses(self):
        for text in ("requests (>=2.0)", "requests(>=2.0)", "requests [socks] ( >=2.0 )"):
            line = self._one(text)
            self.assertEqual((line.kind, line.name), ("requirement", "requests"), text)
            self.assertEqual(line.version_specs, [">=2.0"], text)

    def test_options_after_the_version(self):
        for text in (
            'requests==2.32.3 --config-settings="a=b"',
            "requests==2.32.3 --config-settings a=b --hash=sha256:" + HASH,
            "requests==2.32.3 --hash sha256:" + HASH,
        ):
            line = self._one(text)
            self.assertEqual((line.kind, line.name), ("requirement", "requests"), text)
            self.assertEqual(line.version_specs, ["==2.32.3"], text)
            self.assertEqual(line.hashes, ["sha256:" + HASH] if "--hash" in text else [])

    def test_hash_text_inside_a_url_is_not_a_hash_option(self):
        line = self._one("foo @ http://example.invalid/foo-1.0.zip?--hash=sha256:aa")
        self.assertEqual(line.hashes, [])

    def test_direct_reference_without_spaces(self):
        line = self._one("foo@https://example.invalid/foo-1.0.tar.gz")
        self.assertEqual((line.kind, line.name), ("requirement", "foo"))
        self.assertEqual(line.url, "https://example.invalid/foo-1.0.tar.gz")
        self.assertEqual(line.direct_type, "archive")

    def test_direct_archives(self):
        for text in (
            "https://example.invalid/foo-1.0.tar.gz",
            "HTTPS://example.invalid/foo-1.0.tar.gz",
            "https://example.invalid/a;b/foo-1.0.zip?x=1 ; python_version > '3'",
            "file:///opt/foo-1.0-py3-none-any.whl",
            "wheels/foo-1.0-py3-none-any.whl",
            "wheels\\foo-1.0-py3-none-any.whl",
            "foo-1.0-py3-none-any.whl[dev]",
            "foo-1.0.tar.gz",
            "./foo-1.0.tar.lzma",
            "https://example.invalid/download?id=3#egg=foo",
        ):
            line = self._one(text)
            self.assertEqual(
                (line.kind, line.direct_type, line.name), ("direct", "archive", "foo"), text
            )

    def test_every_archive_extension(self):
        for ext in (
            ".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz", ".tar.xz",
            ".txz", ".tlz", ".tar.lz", ".tar.lzma",
        ):
            line = self._one("my-pkg-1.0" + ext)
            self.assertEqual((line.direct_type, line.name), ("archive", "my-pkg"), ext)

    def test_archive_without_a_version_has_no_name(self):
        self.assertIsNone(self._one("https://example.invalid/archive/main.zip").name)

    def test_folders(self):
        for text in (
            ".", ".[dev]", "..", "./vendor/pkg", "./vendor/pkg[dev]", "vendor/pkg",
            ".\\vendor\\pkg", "file:///opt/pkg",
        ):
            line = self._one(text)
            self.assertEqual((line.kind, line.direct_type), ("direct", "folder"), text)

    def test_url_fragment_hash_counts_as_a_hash(self):
        for alg in ("sha256", "sha384", "sha512"):
            line = self._one("https://example.invalid/foo-1.0.zip#egg=foo&" + alg + "=aa")
            self.assertEqual(line.hashes, [alg + ":aa"])
        self.assertEqual(self._one("https://example.invalid/foo-1.0.zip#md5=aa").hashes, [])

    def test_url_fragment_hash_does_not_switch_on_hash_checking(self):
        pf = parse_text("https://example.invalid/foo-1.0.zip#sha256=aa\n")
        self.assertFalse(pf.any_hash_line)

    def test_short_option_with_attached_value(self):
        line = self._one("-rother.txt")
        self.assertEqual((line.kind, line.option, line.option_value), ("include", "-r", "other.txt"))
        line = self._one("-ihttps://example.invalid/simple")
        self.assertEqual((line.option, line.option_value), ("-i", "https://example.invalid/simple"))

    def test_equals_sign_in_an_option_value(self):
        line = self._one("--index-url https://example.invalid/simple?a=b")
        self.assertEqual(line.option, "--index-url")
        self.assertEqual(line.option_value, "https://example.invalid/simple?a=b")

    def test_several_options_on_one_line(self):
        lines = parse_text("-i https://example.invalid/simple --trusted-host h\n").lines
        self.assertEqual([line.option for line in lines], ["-i", "--trusted-host"])

    def test_lines_that_pip_rejects_stay_invalid(self):
        for text in (
            "requests==2.32.3 --global-option=x",
            "requests==2.32.3 --hash=sha256:xyz",
            "foo bar @ https://example.invalid/foo-1.0.zip",
            "foo @ https://example.invalid/foo-1.0.zip junk",
            "--no-such-option",
            "--index-url",
            "foo=1.0",
        ):
            line = self._one(text)
            self.assertEqual(line.kind, "invalid", text)
            self.assertTrue(line.error, text)

    def test_long_lines_are_read_in_linear_time(self):
        # Quadratic matching would need minutes for these.
        n = 200000
        for text in ("foo" + " " * n + "x", "[" * n, "./" + "[" * n + "]", "=" * n):
            parse_text(text)


class ConflictMarkerTests(unittest.TestCase):
    def _kinds(self, text):
        return [line.kind for line in parse_text(text).lines]

    def test_markers(self):
        for text in ("<<<<<<< HEAD", "<<<<<<<", ">>>>>>> x", "||||||| base", "======="):
            self.assertEqual(self._kinds(text + "\n"), ["conflict"], text)

    def test_near_misses(self):
        for text in ("<<<<<<<HEAD", "<<<<<<<< x", "======", "========", "======= x", "# ======="):
            self.assertNotIn("conflict", self._kinds(text + "\n"), text)

    def test_marker_inside_a_continued_line(self):
        pf = parse_text("foo==1.0 \\\n<<<<<<< HEAD\n    --hash=sha256:aa\n")
        self.assertEqual([line.kind for line in pf.lines], ["requirement", "conflict"])
        self.assertEqual([line.location.line for line in pf.lines], [1, 2])
        self.assertEqual(pf.lines[0].hashes, ["sha256:aa"])


class DecodeTests(unittest.TestCase):
    def test_byte_order_marks(self):
        for encoding in ("utf-8", "utf-8-sig", "utf-16", "utf-32"):
            self.assertEqual(decode_bytes("foo==1.0\n".encode(encoding)), "foo==1.0\n")
        for encoding in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
            data = (chr(0xFEFF) + "foo==1.0\n").encode(encoding)
            self.assertEqual(decode_bytes(data), "foo==1.0\n", encoding)


if __name__ == "__main__":
    unittest.main()

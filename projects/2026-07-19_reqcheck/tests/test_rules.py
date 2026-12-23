"""Rule-firing tests over parsed requirement fixtures."""

import unittest

from reqcheck.parser import parse_text
from reqcheck.rules import audit_parsed


def audit(text: str, include_info: bool = False):
    pf = parse_text(text, path="<fixture>")
    return audit_parsed(pf, include_info=include_info)


def rules_fired(text: str, include_info: bool = False):
    return sorted({f.rule for f in audit(text, include_info=include_info)})


class A001UnpinnedTests(unittest.TestCase):
    def test_ge_triggers(self):
        self.assertIn("REQ-A001", rules_fired("foo>=1.0\n"))

    def test_bare_triggers(self):
        self.assertIn("REQ-A001", rules_fired("foo\n"))

    def test_exact_pin_clean(self):
        self.assertNotIn("REQ-A001", rules_fired("foo==1.0\n"))

    def test_arbitrary_equality_clean(self):
        self.assertNotIn("REQ-A001", rules_fired("foo===1.0-alpha\n"))

    def test_wildcard_pin_still_unpinned(self):
        # '==1.0.*' is not an exact pin per PEP 440 - still unpinned for
        # reproducibility purposes.
        self.assertIn("REQ-A001", rules_fired("foo==1.0.*\n"))

    def test_url_form_not_flagged_by_a001(self):
        # URL/VCS pinning is A006's job.
        self.assertNotIn(
            "REQ-A001",
            rules_fired("git+https://example.com/foo/bar.git@" + "a" * 40 + "#egg=bar\n"),
        )


class A002HashMixTests(unittest.TestCase):
    def test_mixed_hash_discipline_triggers(self):
        text = (
            "foo==1.0 --hash=sha256:" + "a" * 64 + "\n"
            "bar==2.0\n"
        )
        rules = rules_fired(text)
        self.assertIn("REQ-A002", rules)

    def test_none_hashed_clean(self):
        text = "foo==1.0\nbar==2.0\n"
        self.assertNotIn("REQ-A002", rules_fired(text))

    def test_all_hashed_clean(self):
        text = (
            "foo==1.0 --hash=sha256:" + "a" * 64 + "\n"
            "bar==2.0 --hash=sha256:" + "b" * 64 + "\n"
        )
        self.assertNotIn("REQ-A002", rules_fired(text))

    def test_require_hashes_alone_fires_a002_for_unhashed(self):
        text = "--require-hashes\nfoo==1.0\n"
        self.assertIn("REQ-A002", rules_fired(text))


class A003TyposquatTests(unittest.TestCase):
    def test_requsts_triggers(self):
        rules = rules_fired("requsts==1.0\n")
        self.assertIn("REQ-A003", rules)

    def test_requests_clean(self):
        self.assertNotIn("REQ-A003", rules_fired("requests==1.0\n"))


class A004DuplicateTests(unittest.TestCase):
    def test_same_name_twice_triggers(self):
        text = "foo==1.0\nfoo==2.0\n"
        findings = audit(text)
        rules = [f.rule for f in findings]
        self.assertEqual(rules.count("REQ-A004"), 1)

    def test_case_and_punct_normalized(self):
        text = "Beautiful.Soup==4.0\nbeautiful-soup==4.1\n"
        rules = [f.rule for f in audit(text)]
        self.assertIn("REQ-A004", rules)

    def test_distinct_names_clean(self):
        self.assertNotIn("REQ-A004", rules_fired("foo==1.0\nbar==2.0\n"))


class A005TrustedHostTests(unittest.TestCase):
    def test_trusted_host_triggers_error(self):
        findings = audit("--trusted-host internal.example.com\n")
        rules = [(f.rule, f.severity) for f in findings]
        self.assertIn(("REQ-A005", "error"), rules)


class A006VcsTests(unittest.TestCase):
    def test_git_branch_ref_triggers(self):
        rules = rules_fired("git+https://example.com/foo/bar.git@main#egg=bar\n")
        self.assertIn("REQ-A006", rules)

    def test_git_sha_ref_clean(self):
        text = "git+https://example.com/foo/bar.git@" + "a" * 40 + "#egg=bar\n"
        self.assertNotIn("REQ-A006", rules_fired(text))

    def test_editable_vcs_branch_triggers(self):
        rules = rules_fired("-e git+https://example.com/foo/bar.git@main#egg=bar\n")
        self.assertIn("REQ-A006", rules)


class A007HomographTests(unittest.TestCase):
    def test_cyrillic_a_in_name_triggers(self):
        # Cyrillic 'а' (U+0430) - visually indistinguishable from Latin 'a'.
        text = "reqуests==1.0\n"
        rules = rules_fired(text)
        self.assertIn("REQ-A007", rules)

    def test_ascii_only_name_clean(self):
        self.assertNotIn("REQ-A007", rules_fired("requests==1.0\n"))


class A008EditableLocalTests(unittest.TestCase):
    def test_relative_path_triggers(self):
        rules = rules_fired("-e ./local\n")
        self.assertIn("REQ-A008", rules)

    def test_file_url_triggers(self):
        rules = rules_fired("-e file:///abs/path\n")
        self.assertIn("REQ-A008", rules)

    def test_vcs_editable_does_not_trigger_a008(self):
        text = "-e git+https://example.com/foo/bar.git@" + "a" * 40 + "#egg=bar\n"
        self.assertNotIn("REQ-A008", rules_fired(text))


class A009InfoTests(unittest.TestCase):
    def test_info_hidden_by_default(self):
        rules = rules_fired("--index-url https://pypi.example.com/simple\n")
        self.assertNotIn("REQ-A009", rules)

    def test_info_included_when_requested(self):
        rules = rules_fired(
            "--index-url https://pypi.example.com/simple\n", include_info=True
        )
        self.assertIn("REQ-A009", rules)


class OrderingAndFileFieldTests(unittest.TestCase):
    def test_findings_sorted_by_line_then_rule(self):
        text = "foo>=1.0\nbar>=1.0\n"
        findings = audit(text)
        lines = [(f.location.line, f.rule) for f in findings]
        self.assertEqual(lines, sorted(lines))

    def test_file_field_populated(self):
        text = "foo>=1.0\n"
        pf = parse_text(text, path="req.txt")
        findings = audit_parsed(pf)
        for f in findings:
            self.assertEqual(f.file, "req.txt")


HASH = "a" * 64

# The exact layout of `pip-compile --generate-hashes`.
PIP_COMPILE = """\
#
# This file is autogenerated by pip-compile with Python 3.12
# by the following command:
#
#    pip-compile --generate-hashes requirements.in
#
certifi==2024.7.4 \\
    --hash=sha256:{h} \\
    --hash=sha256:{h}
    # via requsts
requsts==2.32.3 \\
    --hash=sha256:{h} \\
    --hash=sha256:{h}
    # via -r requirements.in
foo>=1.0 \\
    --hash=sha256:{h}
    # via
    #   -r requirements.in
    #   requsts
""".format(h=HASH)


def rules_and_lines(text):
    return [(f.rule, f.location.line) for f in audit(text)]


class ContinuedLineTests(unittest.TestCase):
    def test_pip_compile_layout(self):
        self.assertEqual(
            rules_and_lines(PIP_COMPILE), [("REQ-A003", 11), ("REQ-A001", 15)]
        )


class A003A004DirectArchiveTests(unittest.TestCase):
    def test_misspelled_name_in_a_wheel_file_name(self):
        self.assertIn("REQ-A003", rules_fired("wheels/requsts-1.0-py3-none-any.whl\n"))

    def test_duplicate_of_a_requirement(self):
        text = "foo==1.0\nhttps://example.invalid/foo-1.0.tar.gz#sha256=aa\n"
        self.assertEqual(rules_and_lines(text), [("REQ-A004", 2)])


class A010ConflictTests(unittest.TestCase):
    def test_all_four_markers(self):
        text = (
            "<<<<<<< HEAD\nurllib3==2.2.2\n||||||| base\nurllib3==2.2.0\n"
            "=======\n>>>>>>> x\n"
        )
        found = [(f.location.line, f.severity) for f in audit(text) if f.rule == "REQ-A010"]
        self.assertEqual(found, [(1, "error"), (3, "error"), (5, "error"), (6, "error")])


class A011UnencryptedTests(unittest.TestCase):
    def test_archives(self):
        for text in (
            "pkg @ http://example.invalid/pkg-1.0.tar.gz",
            "pkg@http://example.invalid/pkg-1.0.tar.gz",
            "http://example.invalid/pkg-1.0.tar.gz",
            "HTTP://example.invalid/pkg-1.0.tar.gz",
        ):
            self.assertEqual(
                [(f.rule, f.severity) for f in audit(text + "\n")],
                [("REQ-A011", "error")], text,
            )
            self.assertEqual(audit(text + " --hash=sha256:" + HASH + "\n"), [], text)
            self.assertEqual(audit(text + "#sha256=" + HASH + "\n"), [], text)

    def test_repositories(self):
        for scheme in ("git+http", "git+git", "svn+http", "hg+http", "bzr+http"):
            for prefix in ("", "pkg @ ", "-e "):
                text = prefix + scheme + "://example.invalid/pkg@" + "a" * 40 + "#egg=pkg\n"
                self.assertEqual(rules_fired(text), ["REQ-A011"], text)

    def test_encrypted_repository_clean(self):
        text = "git+https://example.invalid/pkg@" + "a" * 40 + "#egg=pkg\n"
        self.assertEqual(rules_fired(text), [])


class A012DirectArchiveTests(unittest.TestCase):
    def test_without_a_hash(self):
        for text in (
            "pkg @ https://example.invalid/pkg-1.0.tar.gz",
            "https://example.invalid/pkg-1.0.tar.gz",
            "file:///opt/pkg-1.0-py3-none-any.whl",
            "wheels/pkg-1.0-py3-none-any.whl",
            "pkg-1.0.tar.gz",
        ):
            self.assertEqual(
                [(f.rule, f.severity) for f in audit(text + "\n")],
                [("REQ-A012", "warn")], text,
            )

    def test_silent_with_a_hash_in_either_notation(self):
        url = "https://example.invalid/pkg-1.0.tar.gz"
        for prefix in ("", "pkg @ "):
            self.assertEqual(audit(prefix + url + " --hash=sha256:" + HASH + "\n"), [])
            self.assertEqual(audit(prefix + url + "#sha256=" + HASH + "\n"), [])

    def test_one_finding_in_a_file_that_otherwise_has_hashes(self):
        hashed = "foo==1.0 --hash=sha256:" + HASH + "\n"
        named = "pkg @ https://example.invalid/pkg-1.0.tar.gz\n"
        plain = "https://example.invalid/pkg-1.0.tar.gz\n"
        self.assertEqual(rules_and_lines(hashed + named), [("REQ-A002", 2)])
        self.assertEqual(rules_and_lines(hashed + plain), [("REQ-A012", 2)])


class A013ExtraIndexTests(unittest.TestCase):
    def test_extra_index_is_a_warning(self):
        findings = audit("--extra-index-url https://example.invalid/simple\n")
        self.assertEqual([(f.rule, f.severity) for f in findings], [("REQ-A013", "warn")])

    def test_single_index_clean(self):
        self.assertEqual(rules_fired("--index-url https://example.invalid/simple\n"), [])


class A014NotCheckedTests(unittest.TestCase):
    def test_line_is_quoted(self):
        for text in (
            "requests==2.32.3 --global-option=x",
            "requests=2.32.3",
            "${PKG_URL}",
            "pkg @ ${PKG_URL}",
            "-r https://example.invalid/base.txt",
            "-r ${BASE}/base.txt",
            "--hash=sha256:aa",
            "--require-hashes foo==1.0",
        ):
            findings = audit(text + "\n")
            self.assertEqual(
                [(f.rule, f.severity) for f in findings], [("REQ-A014", "warn")], text
            )
            self.assertIn("'" + text + "'", findings[0].message)

    def test_requirement_before_an_ignored_option_is_still_checked(self):
        # pip installs the requirement and ignores the rest of the line.
        text = "pkg @ http://example.invalid/pkg-1.0.tar.gz"
        for rest in (" --trusted-host h", " --config-settings a=b junk"):
            self.assertEqual(rules_fired(text + rest + "\n"), ["REQ-A011", "REQ-A014"])

    def test_long_line_is_cut(self):
        self.assertLess(len(audit("foo=" + "x" * 5000 + "\n")[0].message), 300)

    def test_options_of_pip_are_understood(self):
        text = "--no-index\n--pre\n--prefer-binary\n--no-binary :all:\n--use-feature=x\n"
        self.assertEqual(audit(text), [])


class A015LocalFolderTests(unittest.TestCase):
    def test_folder_triggers_and_does_not_suggest_a_hash(self):
        for text in (".", ".[dev]", "./vendor/pkg", "pkg @ file:///opt/pkg"):
            findings = audit(text + "\n")
            self.assertEqual(
                [(f.rule, f.severity) for f in findings], [("REQ-A015", "warn")], text
            )
            self.assertNotIn("hash", findings[0].message + findings[0].suggestion)

    def test_editable_folder_is_a008_only(self):
        self.assertEqual(rules_fired("-e ./vendor/pkg\n"), ["REQ-A008"])


class A016UnencryptedIndexTests(unittest.TestCase):
    def test_index_and_link_pages(self):
        for option in ("-i ", "--index-url ", "--index-url=", "-f ", "--find-links "):
            findings = audit(option + "http://example.invalid/simple\n")
            self.assertEqual(
                [(f.rule, f.severity) for f in findings], [("REQ-A016", "warn")], option
            )

    def test_extra_index(self):
        self.assertEqual(
            rules_fired("--extra-index-url http://example.invalid/simple\n"),
            ["REQ-A013", "REQ-A016"],
        )

    def test_https_and_folder_clean(self):
        self.assertEqual(rules_fired("-f https://example.invalid/x\n-f ./wheels\n"), [])


class A005SeveralOptionsTests(unittest.TestCase):
    def test_trusted_host_behind_another_option(self):
        text = "-i https://example.invalid/simple --trusted-host example.invalid\n"
        self.assertEqual(rules_fired(text), ["REQ-A005"])


if __name__ == "__main__":
    unittest.main()

#
# The contents of this file are subject to the terms of the Common Development and
# Distribution License (the License). You may not use this file except in compliance with the
# License.
#
# You can obtain a copy of the License at legal/CDDLv1.0.txt. See the License for the
# specific language governing permission and limitations under the License.
#
# When distributing Covered Software, include this CDDL Header Notice in each file and include
# the License file at legal/CDDLv1.0.txt. If applicable, add the following below the CDDL
# Header, with the fields enclosed by brackets [] replaced by your own identifying
# information: "Portions copyright [year] [name of copyright owner]".
#
# Copyright 2026 3A Systems, LLC.
#

"""Check stable-channel selection, the prepared manifest, and release names."""

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import nginx_sources
import release


class StableVersionTest(unittest.TestCase):
    def test_selects_first_stable_item_only(self):
        xml = b"""<!DOCTYPE versions SYSTEM "../dtd/versions.dtd">
          <versions>
            <download tag="mainline"><item ver="1.31.9" /></download>
            <download tag="stable" changes="1.30">
              <item ver="1.30.8" />
              <item ver="1.30.7" />
            </download>
            <download tag="legacy"><item ver="1.28.3" /></download>
          </versions>"""
        self.assertEqual(nginx_sources.stable_version(xml), "1.30.8")

    def test_rejects_missing_ambiguous_or_malformed_stable_versions(self):
        inputs = (
            b'<download tag="mainline"><item ver="1.31.9" /></download>',
            b'<download tag="stable" />',
            b'<download tag="stable"><item ver="../../bad" /></download>',
            b'<download tag="stable"><item ver="1.30.8" /></download>'
            b'<download tag="stable"><item ver="1.28.3" /></download>',
        )
        for xml in inputs:
            with self.subTest(xml=xml), self.assertRaises(ValueError):
                nginx_sources.stable_version(b"<versions>" + xml + b"</versions>")


class PreparedManifestTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.directory = Path(work.name)
        self.archive = self.directory / "nginx-1.30.8.tar.gz"
        archive_data = b"prepared archive fixture"
        self.archive.write_bytes(archive_data)
        data = {"version": "1.30.8", "sha256": hashlib.sha256(archive_data).hexdigest()}
        (self.directory / "manifest.json").write_text(json.dumps(data))

    def test_accepts_matching_version_and_digest(self):
        self.assertEqual(nginx_sources.verify(self.directory, "1.30.8"), "1.30.8")

    def test_rejects_archive_modified_after_preparation(self):
        self.archive.write_bytes(b"damaged archive")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            nginx_sources.verify(self.directory, "1.30.8")

    def test_rejects_sources_from_a_different_build_version(self):
        with self.assertRaisesRegex(ValueError, "1.30.7"):
            nginx_sources.verify(self.directory, "1.30.7")


class ReleaseAssetsTest(unittest.TestCase):
    def test_expects_all_seven_nginx_lanes_for_the_build_version(self):
        assets = release.expected_assets("4.2.0", "1.30.8")
        self.assertEqual(len(assets), 30)
        self.assertEqual({name for name in assets if name.startswith("NGINX_")}, {
            "NGINX_1.30.8_Linux_4.2.0.zip",
            "NGINX_1.30.8_Linux_64bit_4.2.0.zip",
            "NGINX_1.30.8_Linux_arm64_4.2.0.zip",
            "NGINX_1.30.8_Darwin_64bit_4.2.0.zip",
            "NGINX_1.30.8_Darwin_arm64_4.2.0.zip",
            "NGINX_1.30.8_SunOS_X86_4.2.0.zip",
            "NGINX_1.30.8_SunOS_X86_64bit_4.2.0.zip",
        })

    def test_rejects_missing_build_output(self):
        with self.assertRaises(ValueError):
            release.expected_assets("4.2.0", "")


if __name__ == "__main__":
    unittest.main()

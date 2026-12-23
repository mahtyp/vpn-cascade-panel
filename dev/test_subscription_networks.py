"""Справочник сетей без обращения к внешним ресурсам."""
import gzip
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import subscription_networks as nets

DATA = (b"1.0.0.1\t1.1.1.1\t64501\tUS\tExample\n"
        b"8.8.4.4\t8.8.8.8\t0\tNone\tNot routed\n"
        b"2606:4700::\t2606:4700:ffff:ffff:ffff:ffff:ffff:ffff\t64502\tFI\tTest network\n")


class Networks(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        for option in (patch.object(nets, "CACHE", Path(directory.name) / "ip.tsv"),
                       patch.object(nets, "_retry_after", 0)):
            option.start()
            self.addCleanup(option.stop)

    def test_one_download_for_all_addresses(self):
        entries = [dict(ip=x) for x in ("1.0.0.1", "1.1.1.1", "8.8.8.8", "2606:4700::1", "9.9.9.9")]
        with patch("urllib.request.urlopen", return_value=io.BytesIO(gzip.compress(DATA))) as request:
            self.assertEqual(nets.describe([dict(ip="10.0.0.1")])[1], "local")
            request.assert_not_called()
            rows, status = nets.describe(entries)
            self.assertEqual(status, "ok")
            self.assertEqual([r.get("asn") for r in rows], [64501, 64501, None, 64502, None])
            self.assertEqual(rows[3]["country"], "FI")
            self.assertEqual(nets.describe(entries), (rows, "ok"))
            request.assert_called_once()
            self.assertEqual(request.call_args.args[0].full_url, nets.URL)

    def test_corrupt_update_keeps_old_data(self):
        nets.CACHE.write_bytes(DATA)
        os.utime(nets.CACHE, (0, 0))
        with patch("urllib.request.urlopen", return_value=io.BytesIO(gzip.compress(b"not a table"))):
            rows, status = nets.describe([dict(ip="1.1.1.1")])
        self.assertEqual(status, "stale")
        self.assertEqual(rows[0]["asn"], 64501)
        self.assertEqual(nets.CACHE.read_bytes(), DATA)

    def test_offline_preserves_ip_and_time(self):
        entries = [dict(ip="1.1.1.1", last=1700000000)]
        with patch("urllib.request.urlopen", side_effect=TimeoutError) as request:
            for _ in range(2):
                self.assertEqual(nets.describe(entries), (entries, "unavailable"))
            request.assert_called_once()

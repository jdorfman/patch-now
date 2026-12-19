#!/usr/bin/env python3
"""
Tests for async CVE data downloader.

Tests cache validity and KEV parsing.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest


sys.path.insert(0, str(Path(__file__).parent.parent / "data"))


class TestAsyncDownloaderCacheValidity:
    """Tests for cache validity checking."""

    def test_cache_validity_for_missing_file(self, tmp_path):
        """Missing file should report invalid cache."""
        try:
            from async_downloader import AsyncCVEDownloader
        except ImportError:
            pytest.skip("async_downloader not available")

        downloader = AsyncCVEDownloader(cache_dir=tmp_path, quiet=True)

        assert downloader._is_cache_valid(tmp_path / "missing.json") is False

    def test_cache_validity_for_existing_file(self, tmp_path):
        """Recent file should report valid cache."""
        try:
            from async_downloader import AsyncCVEDownloader
        except ImportError:
            pytest.skip("async_downloader not available")

        test_file = tmp_path / "test.json"
        test_file.write_text('{"test": true}')

        downloader = AsyncCVEDownloader(cache_dir=tmp_path, quiet=True)

        assert downloader._is_cache_valid(test_file) is True


class TestEpssKevParsing:
    """Tests for EPSS and KEV data parsing."""

    def test_parse_kev_json(self, tmp_path):
        """KEV JSON parsing works correctly."""
        try:
            from async_downloader import AsyncCVEDownloader
        except ImportError:
            pytest.skip("async_downloader not available")

        # Create fake KEV data
        kev_data = {
            "vulnerabilities": [
                {"cveID": "CVE-2024-0001"},
                {"cveID": "CVE-2024-0002"},
                {"cveID": "CVE-2023-9999"},
            ]
        }

        downloader = AsyncCVEDownloader(cache_dir=tmp_path, quiet=True)
        downloader.kev_cache_file.write_text(json.dumps(kev_data))

        result = downloader.parse_kev()

        assert result is not None
        assert len(result) == 3
        assert "CVE-2024-0001" in result
        assert "CVE-2024-0002" in result
        assert "CVE-2023-9999" in result

    def test_parse_kev_handles_missing_file(self, tmp_path):
        """KEV parsing handles missing file gracefully."""
        try:
            from async_downloader import AsyncCVEDownloader
        except ImportError:
            pytest.skip("async_downloader not available")

        downloader = AsyncCVEDownloader(cache_dir=tmp_path, quiet=True)

        result = downloader.parse_kev()

        assert result is None

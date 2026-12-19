#!/usr/bin/env python3
"""
The file system implementations and the fakes other tests inject both satisfy the protocols.
"""

from __future__ import annotations

import sys
from pathlib import Path


sys.path.insert(0, str(Path(__file__).parent.parent / "data"))

from protocols import (
    DataReader,
    DataWriter,
    FileSystemDataReader,
    FileSystemDataWriter,
    HttpClient,
)

# Import fakes from tests directory
from tests.fakes import FakeDataReader, FakeDataWriter, FakeHttpClient


class TestProtocolConformance:
    """Tests that implementations conform to protocols."""

    def test_fake_http_client_is_http_client(self):
        """FakeHttpClient conforms to HttpClient protocol."""
        client = FakeHttpClient()
        assert isinstance(client, HttpClient)

    def test_fake_data_reader_is_data_reader(self):
        """FakeDataReader conforms to DataReader protocol."""
        reader = FakeDataReader()
        assert isinstance(reader, DataReader)

    def test_fake_data_writer_is_data_writer(self):
        """FakeDataWriter conforms to DataWriter protocol."""
        writer = FakeDataWriter()
        assert isinstance(writer, DataWriter)

    def test_filesystem_reader_is_data_reader(self):
        """FileSystemDataReader conforms to DataReader protocol."""
        reader = FileSystemDataReader()
        assert isinstance(reader, DataReader)

    def test_filesystem_writer_is_data_writer(self):
        """FileSystemDataWriter conforms to DataWriter protocol."""
        writer = FileSystemDataWriter()
        assert isinstance(writer, DataWriter)


class TestFileSystemIntegration:
    """Integration tests for FileSystem implementations with real files."""

    def test_reader_reads_real_json(self, tmp_path):
        """FileSystemDataReader reads actual JSON files."""
        test_file = tmp_path / "test.json"
        test_file.write_text('{"key": "value"}')

        reader = FileSystemDataReader()
        data = reader.read_json(test_file)

        assert data == {"key": "value"}

    def test_writer_writes_real_json(self, tmp_path):
        """FileSystemDataWriter writes actual JSON files."""
        test_file = tmp_path / "output.json"

        writer = FileSystemDataWriter()
        writer.write_json(test_file, {"result": 42})

        # Verify with reader
        reader = FileSystemDataReader()
        assert reader.read_json(test_file) == {"result": 42}

    def test_reader_exists_check(self, tmp_path):
        """FileSystemDataReader checks file existence correctly."""
        existing = tmp_path / "exists.txt"
        existing.write_text("content")

        reader = FileSystemDataReader()

        assert reader.exists(existing) is True
        assert reader.exists(tmp_path / "missing.txt") is False

    def test_writer_creates_directories(self, tmp_path):
        """FileSystemDataWriter creates directories."""
        new_dir = tmp_path / "new" / "nested" / "dir"

        writer = FileSystemDataWriter()
        writer.mkdir(new_dir)

        assert new_dir.exists()
        assert new_dir.is_dir()

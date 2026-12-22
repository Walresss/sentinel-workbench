"""Content-addressed filesystem artifact store.

Objects live at ``<root>/<sha[:2]>/<sha>``; writes go to a temporary file and are atomically renamed. The store
never interprets content (no extraction, no execution). ``path_for_readonly_mount`` belongs to the sandbox tier
and is not implemented on the Windows development tier.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy.orm import Session

from sentinel.core.errors import ErrorClass, SentinelError
from sentinel.core.ids import uuid7
from sentinel.db.repositories import ArtifactRepository


@dataclass(frozen=True)
class ArtifactRef:
    id: uuid.UUID
    sha256_hex: str
    size_bytes: int
    media_type: str


class FilesystemArtifactStore:
    backend = "filesystem"

    def __init__(self, root: Path) -> None:
        self.root = root

    def _path(self, sha_hex: str) -> Path:
        return self.root / sha_hex[:2] / sha_hex

    def put(self, session: Session, data: bytes, media_type: str, *, max_bytes: int) -> ArtifactRef:
        if len(data) > max_bytes:
            raise SentinelError(ErrorClass.INVALID_INPUT, f"artifact exceeds {max_bytes} bytes")
        digest = hashlib.sha256(data).digest()
        sha_hex = digest.hex()
        path = self._path(sha_hex)
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                os.replace(tmp, path)
            except BaseException:
                Path(tmp).unlink(missing_ok=True)
                raise
        row = ArtifactRepository(session).insert_or_get(
            {
                "id": uuid7(),
                "sha256": digest,
                "size_bytes": len(data),
                "media_type": media_type,
                "storage_backend": self.backend,
                "storage_key": f"{sha_hex[:2]}/{sha_hex}",
            }
        )
        return ArtifactRef(row.id, sha_hex, row.size_bytes, row.media_type)

    def read(self, session: Session, artifact_id: uuid.UUID) -> bytes:
        row = ArtifactRepository(session).get(artifact_id)
        if row is None:
            raise SentinelError(ErrorClass.NOT_FOUND, "artifact not found")
        data = self._path(row.sha256.hex()).read_bytes()  # derived from the digest, never a stored path
        if hashlib.sha256(data).digest() != row.sha256:
            raise SentinelError(ErrorClass.INVALID_RESPONSE, "artifact content does not match its digest")
        return data

    def check_writable(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.root, prefix=".probe-")
        os.close(fd)
        Path(tmp).unlink()

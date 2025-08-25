from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Dict, List
from pathlib import Path
from .encryption import encrypt_bytes, decrypt_bytes


@dataclass
class PasswordVault:
    path: str
    _data: Dict[str, Dict[str, str]] = field(default_factory=dict)
    _loaded: bool = False

    def create(self, master_password: str) -> None:
        self._data = {}
        self._loaded = True
        self.save(master_password)

    def load(self, master_password: str) -> None:
        file = Path(self.path)
        if not file.exists():
            self._data = {}
            self._loaded = True
            return
        content = file.read_bytes()
        plaintext = decrypt_bytes(master_password, content)
        self._data = json.loads(plaintext.decode("utf-8"))
        self._loaded = True

    def save(self, master_password: str | None = None) -> None:
        file = Path(self.path)
        if master_password is None:
            # require explicit password on first save after load
            raise ValueError("master_password required on save")
        content = json.dumps(self._data, indent=2).encode("utf-8")
        enc = encrypt_bytes(master_password, content)
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(enc)

    def add_entry(self, name: str, username: str, password: str) -> None:
        self._ensure_loaded()
        self._data[name] = {"username": username, "password": password}

    def delete_entry(self, name: str) -> None:
        self._ensure_loaded()
        if name in self._data:
            del self._data[name]

    def list_entries(self) -> List[Dict[str, str]]:
        self._ensure_loaded()
        return [{"name": k, **v} for k, v in sorted(self._data.items())]

    def _ensure_loaded(self):
        if not self._loaded:
            raise RuntimeError("Vault not loaded")


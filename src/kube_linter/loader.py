from __future__ import annotations

from pathlib import Path
from typing import Any, List
import yaml

def load_yaml_documents(path: Path) -> List[Any]:
    """Load all YAML documents from a file and return them as a list.

    Returns an empty list when file is empty. Uses safe_load_all.
    """
    with path.open("r", encoding="utf-8") as fh:
        docs = list(yaml.safe_load_all(fh) or [])
    return docs
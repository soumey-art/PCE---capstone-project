"""Make the flat ``asset-discovery`` directory importable under pytest.

The directory name contains a hyphen, so the modules are imported as top-level
modules (``import cmdb``) from this directory, exactly as ``scanner.py`` and
``api.py`` do when run from the repo.
"""

import sys
from pathlib import Path

ASSET_DISCOVERY = Path(__file__).resolve().parent
if str(ASSET_DISCOVERY) not in sys.path:
    sys.path.insert(0, str(ASSET_DISCOVERY))

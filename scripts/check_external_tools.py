from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cyberhide import external_tools
import json

print(json.dumps(external_tools.detailed_status(), indent=2, ensure_ascii=False))

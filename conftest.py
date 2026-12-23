"""Makes the packages in this repo importable for pytest without installing anything.

The repo root holds this project's package. Vendored libraries live in folders of the
same name with the package inside (keyforge/keyforge, ...), so those folders go on
sys.path too.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
paths = [HERE] + [os.path.join(HERE, d) for d in sorted(os.listdir(HERE))
                  if os.path.isdir(os.path.join(HERE, d, d))]
for p in paths:
    if p not in sys.path:
        sys.path.insert(0, p)

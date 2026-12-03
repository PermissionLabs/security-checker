import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILL_SCRIPTS = os.path.join(ROOT, "skills", "security-checker", "scripts")
for p in (ROOT, SKILL_SCRIPTS, os.path.join(ROOT, "scripts")):
    if p not in sys.path:
        sys.path.insert(0, p)

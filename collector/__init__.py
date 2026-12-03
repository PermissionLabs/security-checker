"""security-checker feed collector (Python standard library only)."""
import os
import sys

__version__ = "0.1.0"

_HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(_HERE)
SKILL_SCRIPTS = os.path.join(REPO_ROOT, "skills", "security-checker", "scripts")
if SKILL_SCRIPTS not in sys.path:
    # checklib (versions, templates, schema validator) is shared with the skill
    # so the collector and the receiving side use exactly the same rules.
    sys.path.insert(0, SKILL_SCRIPTS)

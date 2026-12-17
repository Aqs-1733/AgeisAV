"""Explicit opt-in profiles; public remains the unmodified default."""
import os
PROFILES = ("public", "course", "report_candidates")
YARA_PROFILES = (*PROFILES, "multiformat")
def profile(value=None):
    result = os.environ.get("AEGISAV_RULE_PROFILE", "public") if value is None else value
    if result not in PROFILES:
        raise ValueError("Unknown rule profile")
    return result
def extra_dirs(root, value=None):
    selected = profile(value)
    return tuple(root / name for name in PROFILES[1:PROFILES.index(selected)+1])


def yara_dirs(root, value=None):
    selected = os.environ.get("AEGISAV_RULE_PROFILE", "public") if value is None else value
    if selected == "multiformat":
        return (*extra_dirs(root, "report_candidates"), root / selected)
    return extra_dirs(root, selected)

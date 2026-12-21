"""Explicit opt-in profiles; public remains the unmodified default."""
import os
PROFILES = ("public", "course", "report_candidates")
YARA_PROFILES = (*PROFILES, "multiformat")
SIGMA_PROFILES = (*PROFILES, "textbook")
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


def sigma_profile(value=None):
    selected = os.environ.get("AEGISAV_RULE_PROFILE", "public") if value is None else value
    if selected not in SIGMA_PROFILES:
        raise ValueError("Unknown Sigma rule profile")
    return selected


def sigma_dirs(root, value=None):
    selected = sigma_profile(value)
    if selected == "textbook":
        return (*extra_dirs(root, "report_candidates"), root / "textbook_sysmon")
    return extra_dirs(root, selected)

"""XCT SOForensic — static forensic triage for ELF / Android native libraries."""

from .analyzer import analyze_bytes, analyze_file, is_elf, TOOL_NAME, TOOL_VERSION
from .elf import ELF, ELFError

__all__ = ["analyze_bytes", "analyze_file", "is_elf", "ELF", "ELFError",
           "TOOL_NAME", "TOOL_VERSION"]
__version__ = "1.0.0"

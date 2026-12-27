"""Moved to agentrust_trace.behavior; this name stays for older imports."""

import sys

from agentrust_trace import behavior

sys.modules[__name__] = behavior

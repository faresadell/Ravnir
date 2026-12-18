"""Analysis framework: file identification, controlled tool execution, adapters, registry."""
from .. import compat

if compat.WINDOWS:                    # before anything imports .runner: it needs `resource`, which Windows lacks (see compat.windows_runner)
    compat.windows_runner()

from .adapter import ObservationData, ParsedOutput, ToolAdapter, ToolInfo  # noqa: F401,E402
from .filetype import FileType, identify  # noqa: F401,E402
from .registry import AdapterRegistry, PLANNED, default_registry  # noqa: F401,E402
from .runner import Limits, RunResult, network_isolation_available, run_isolated  # noqa: F401,E402

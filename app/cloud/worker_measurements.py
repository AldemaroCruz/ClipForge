"""Temporary-file ownership and content-free media worker measurements."""
from contextlib import nullcontext
import json
import math
import os
from pathlib import Path
import re
import stat
import tempfile
import time

from ..state import write_json_atomic

SCRATCH_ENV = "CLIPFORGE_WORKER_SCRATCH"
ENTRY_ENV = "CLIPFORGE_WORKER_ENTRY_EPOCH"
CLAIM_ENV = "CLIPFORGE_WORKER_CLAIM_EPOCH"
MODULE_ENTRY_ENV = "CLIPFORGE_WORKER_MODULE_ENTRY_EPOCH"
IMPORTS_END_ENV = "CLIPFORGE_WORKER_IMPORTS_END_EPOCH"
WRAPPER_ENTRY_ENV = "CLIPFORGE_WORKER_WRAPPER_ENTRY_EPOCH"
PYTHON_LAUNCH_ENV = "CLIPFORGE_WORKER_PYTHON_LAUNCH_EPOCH"
IMPORT_SECONDS_ENV = "CLIPFORGE_WORKER_IMPORT_SECONDS"
IMPORTS_TO_DRAIN_ENV = "CLIPFORGE_WORKER_IMPORTS_TO_DRAIN_SECONDS"
DRAIN_TO_CLAIM_ENV = "CLIPFORGE_WORKER_DRAIN_TO_CLAIM_SECONDS"
IDLE_BEFORE_CLAIM_ENV = "CLIPFORGE_WORKER_IDLE_BEFORE_CLAIM_SECONDS"
TASK_ORDINAL_ENV = "CLIPFORGE_WORKER_TASK_ORDINAL"
SCRATCH_PREFIX = "clipforge-worker-"
SAMPLE_INTERVAL_SECONDS = 2
CGROUP = Path("/sys/fs/cgroup")
PROC = Path("/proc")
STAGES = {"prepare", "download", "probe", "validation", "model_load", "transcription", "selection", "tracking",
          "analyze", "render", "audio_processing", "publish"}


def scratch_context():
    """Borrow the supervisor's private task directory, or own a standalone one."""
    inherited = os.getenv(SCRATCH_ENV)
    if inherited is None:
        return tempfile.TemporaryDirectory(prefix=SCRATCH_PREFIX)
    path = Path(inherited)
    if (path.parent != Path(tempfile.gettempdir()).resolve()
            or not re.fullmatch(SCRATCH_PREFIX + r"[a-z0-9_]{8}", path.name)):
        raise ValueError("Invalid worker scratch directory")
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or
            (os.name == "posix" and (info.st_mode & 0o077 or info.st_uid != os.geteuid()))):
        raise ValueError("Worker scratch directory must be private and owned")
    return nullcontext(str(path))


def record_stage(scratch, timings, name, began):
    timings[name] = round(time.monotonic() - began, 6)
    try:
        write_json_atomic(Path(scratch) / "worker-stages.json", timings)
    except OSError:
        return


def _read_number(path):
    try:
        return int(path.read_text(encoding="ascii"))
    except (OSError, ValueError):
        return None


def _child_rss(pid):
    try:
        with (PROC / str(pid) / "status").open(encoding="ascii") as status:
            for line in status:
                if line.startswith("VmHWM:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        return None
    return None


def _file_bytes(directory):
    total = 0
    for folder, _, names in os.walk(directory):
        for name in names:
            try:
                info = (Path(folder) / name).lstat()
            except OSError:
                info = None
            if info is not None and stat.S_ISREG(info.st_mode):
                total += info.st_size
    return total


def _metrics(path):
    try:
        with path.open("rb") as source:
            data = json.loads(source.read(16385))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _valid_seconds(value):
    return type(value) in {int, float} and 0 <= value <= 86400 and math.isfinite(value)


def _timings(data):
    if not isinstance(data, dict):
        return {}
    return {key: value for key, value in data.items() if key in STAGES and _valid_seconds(value)}


def _clip_renders(data):
    if not isinstance(data, list) or not 1 <= len(data) <= 5:
        return None
    keys = {"render_seconds", "seconds_since_recorder_start"}
    if any(not isinstance(item, dict) or set(item) != keys
           or not all(_valid_seconds(value) for value in item.values()) for item in data):
        return None
    return data


def _render_rss():
    # Linux reports each high-water mark in KiB. RUSAGE_CHILDREN is the
    # largest reaped child (typically FFmpeg), never a container aggregate.
    try:
        import resource

        return {"worker_process_peak_rss_bytes": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024,
                "largest_child_peak_rss_bytes": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss * 1024}
    except (ImportError, OSError):
        return {}


def _env_epoch(name):
    try:
        value = float(os.getenv(name, ""))
    except ValueError:
        return None
    return value if math.isfinite(value) and value > 0 else None


def startup_identity():
    execution = os.getenv("CLOUD_RUN_EXECUTION", "")
    if not re.fullmatch(r"clipforge-int-worker-[a-z0-9]{5,12}", execution):
        return {}
    identity = {"execution": execution}
    for key, variable, digits in (("task_index", "CLOUD_RUN_TASK_INDEX", 3),
                                  ("task_attempt", "CLOUD_RUN_TASK_ATTEMPT", 2)):
        value = os.getenv(variable, "")
        if re.fullmatch(rf"0|[1-9][0-9]{{0,{digits}}}", value):
            identity[key] = int(value)
    return identity


def startup_markers():
    return {key: stamp for key, variable in (("wrapper_entry_epoch", WRAPPER_ENTRY_ENV),
                                              ("python_launch_epoch", PYTHON_LAUNCH_ENV))
            if (stamp := _env_epoch(variable)) is not None}


def _local_startup_seconds():
    timings = {}
    for key, variable in (("python_module_to_imports_complete", IMPORT_SECONDS_ENV),
                          ("imports_complete_to_drain", IMPORTS_TO_DRAIN_ENV),
                          ("drain_to_claim_return", DRAIN_TO_CLAIM_ENV),
                          ("worker_idle_before_claim_seconds", IDLE_BEFORE_CLAIM_ENV)):
        try:
            value = float(os.getenv(variable, ""))
        except ValueError:
            continue
        if _valid_seconds(value):
            timings[key] = value
    return timings


def _recorded_task(directory, task):
    kind = "process" if task["kind"] == "clip_process" else task["kind"]
    return _metrics(directory / task["job_id"] / "metrics" / f"{kind}-{task['item_id']}.json")


def completed_receipt(directory, task, timings):
    """Capture a completed task's timings within the same publication fence."""
    directory = Path(directory)
    metrics = _recorded_task(directory, task)
    # Cross-process timestamps come from UTC wall time. In-process durations
    # use monotonic clocks. A claim by an existing supervisor may have no
    # measured Cloud Run dispatch for the task.
    timestamps = {"activated_epoch": task["created_at"].timestamp(),
                  "dispatch_ack_epoch": task["dispatch_ack_epoch"]}
    for name, variable in (("worker_entry_epoch", ENTRY_ENV), ("claim_epoch", CLAIM_ENV)):
        stamp = _env_epoch(variable)
        if stamp is not None:
            timestamps[name] = stamp
    operation = task.get("dispatch_operation") or ""
    startup = {"module_entry_epoch": _env_epoch(MODULE_ENTRY_ENV), "imports_end_epoch": _env_epoch(IMPORTS_END_ENV),
               **startup_identity(), **startup_markers()}
    ordinal = os.getenv(TASK_ORDINAL_ENV, "")
    if re.fullmatch(r"[1-9][0-9]{0,4}", ordinal):
        startup["worker_task_ordinal"] = int(ordinal)
    if type(task.get("dispatch_attempt")) is int:
        startup["dispatch_attempt"] = task["dispatch_attempt"]
    if local_seconds := _local_startup_seconds():
        startup["monotonic_seconds"] = local_seconds
    if re.fullmatch(r"projects/(?:clipforgebeta2|816643438938)/locations/us-central1/operations/[a-z0-9-]{8,80}", operation):
        startup["dispatch_operation"] = operation
    return {"schema": 1, "task_id": task["id"], "fence": task["fence"],
            "kind": task["kind"], "timestamps": {**timestamps, "upload_complete_observed_epoch": time.time()},
            "startup": startup,
            "stage_seconds": _timings(metrics.get("stage_seconds")) | _timings(timings),
            "container_peak_bytes_through_upload": _read_number(CGROUP / "memory.peak"),
            **_render_rss()}


class WorkerMeasurements:
    def __init__(self, directory, task, execution):
        self.directory = Path(directory)
        self.task = task
        self.execution = execution
        self.scratch = 0
        self.memory = None
        self.rss = None
        self.limit = _read_number(CGROUP / "memory.max")

    def sample(self, pid=None):
        self.scratch = max(self.scratch, _file_bytes(self.directory))
        if self.limit is not None:
            current = _read_number(CGROUP / "memory.current")
            if current is not None:
                self.memory = max(self.memory or 0, current)
        if pid is not None:
            rss = _child_rss(pid)
            if rss is not None:
                self.rss = max(self.rss or 0, rss)

    def receipt(self, status):
        self.sample()
        task = self.task
        task_metrics = _recorded_task(self.directory, task)
        stages = _timings(task_metrics.get("stage_seconds")) | _timings(_metrics(self.directory / "worker-stages.json"))
        return {
            "event": "worker_resources", "execution": self.execution, "job_id": task["job_id"],
            "task_id": task["id"], "fence": task["fence"], "kind": task["kind"], "status": status,
            "scratch_max_sampled_bytes": self.scratch, "cgroup_memory_max_sampled_bytes": self.memory,
            "cgroup_memory_peak_bytes_execution": _read_number(CGROUP / "memory.peak") if self.limit is not None else None,
            "cgroup_memory_limit_bytes": self.limit, "child_rss_max_sampled_bytes": self.rss,
            "sample_interval_seconds": SAMPLE_INTERVAL_SECONDS, "stage_seconds": stages,
            "clip_renders": _clip_renders(task_metrics.get("clip_renders")),
        }

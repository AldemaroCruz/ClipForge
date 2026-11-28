#!/bin/bash
wrapper_entry="${EPOCHREALTIME}"
python_path=/opt/clipforge/venv/bin/python

# Cloud Run sets the command to "python", retaining it for older images.
# Only the ordinary worker invocation emits timing. Fixture overrides keep
# their existing argv and output, and task children use sys.executable.
if [[ "${1-}" == -m && "${2-}" == app.cloud.worker &&
      "${CLOUD_RUN_JOB-}" == clipforge-int-worker &&
      "${CLOUD_RUN_EXECUTION-}" =~ ^clipforge-int-worker-[a-z0-9]{5,12}$ &&
      "${CLOUD_RUN_TASK_INDEX-}" =~ ^(0|[1-9][0-9]{0,3})$ &&
      "${CLOUD_RUN_TASK_ATTEMPT-}" =~ ^(0|[1-9][0-9]{0,2})$ &&
      "$wrapper_entry" =~ ^[0-9]+\.[0-9]{6}$ ]]; then
    export CLIPFORGE_WORKER_WRAPPER_ENTRY_EPOCH="$wrapper_entry"
    printf '{"event":"worker_wrapper_entry","execution":"%s","task_index":%s,"task_attempt":%s,"event_epoch":%s}\n' \
       "$CLOUD_RUN_EXECUTION" "$CLOUD_RUN_TASK_INDEX" "$CLOUD_RUN_TASK_ATTEMPT" "$wrapper_entry"
    export CLIPFORGE_WORKER_PYTHON_LAUNCH_EPOCH="${EPOCHREALTIME}"
    exec "$python_path" -u "$@"
fi

exec "$python_path" "$@"

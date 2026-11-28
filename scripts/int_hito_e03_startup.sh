#!/usr/bin/env bash
set -euo pipefail
umask 077

[[ "$GITHUB_WORKFLOW_REF" == 'AldemaroCruz/ClipForge/.github/workflows/int-hito-b.yml@refs/heads/ci/bootstrap-sec03' ]]
[[ "$GITHUB_SHA" == "$APPROVED_COMMIT" && "$GITHUB_SHA" =~ ^[a-f0-9]{40}$ ]]
[[ "$DELIVERY_DIR" == "$RUNNER_TEMP"/clipforge-beta-deploy.* ]]
reports="$DELIVERY_DIR/reports"
scratch="$DELIVERY_DIR/startup-e03"
mkdir "$scratch"

access=""
if access="$(timeout 20s gcloud auth print-access-token --quiet 2>"$scratch/access.err")"; then
    [[ "$access" =~ ^[A-Za-z0-9._-]{40,4096}$ ]] || access=""
else
    access=""
fi

api='https://run.googleapis.com/v2'
scope='projects/clipforgebeta2/locations/us-central1/jobs/clipforge-int-worker/executions'
task_fields='name,execution,index,retried,createTime,scheduledTime,startTime,completionTime'
log_fields='json(timestamp,receiveTimestamp,labels,jsonPayload.event,jsonPayload.execution,jsonPayload.task_id,jsonPayload.job_id,jsonPayload.fence,jsonPayload.event_epoch,jsonPayload.module_entry_epoch,jsonPayload.claim_epoch,jsonPayload.request_epoch,jsonPayload.operation)'

capture_resource() {
    local url="$1" target="$2" http
    if [[ -z "$access" ]]; then
        printf 'credential_unavailable'
    elif http="$(printf 'Authorization: Bearer %s\n' "$access" |
        curl --silent --show-error --globoff --proto '=https' --connect-timeout 5 --max-time 12 --max-filesize 1048576 \
            --header @- --output "$target.tmp" --write-out '%{http_code}' "$url" 2>"$target.err")"; then
        if [[ "$http" == 200 ]] && jq -e 'type == "object"' "$target.tmp" >/dev/null; then
            mv -- "$target.tmp" "$target"
            printf 'available'
        elif [[ "$http" == 200 ]]; then
            printf 'response_invalid'
        else
            printf 'http_%s' "$http"
        fi
    else
        printf 'transport_unavailable'
    fi
}

capture_log() {
    local filter="$1" target="$2"
    if [[ -z "$filter" ]]; then
        printf 'identity_unavailable'
    elif timeout 20s gcloud logging read "$filter" --project=clipforgebeta2 --limit=10 --freshness=7d --quiet \
        --format="$log_fields" > "$target.tmp" 2> "$target.err" && jq -e 'type == "array"' "$target.tmp" >/dev/null; then
        mv -- "$target.tmp" "$target"
        printf 'available'
    elif grep -Eiq 'PERMISSION_DENIED|permission.*denied|logging[.]logEntries[.]list' "$target.err"; then
        printf 'permission_denied'
    else
        printf 'unavailable'
    fi
}

collect_case() {
    local label="$1"
    shift
    local subject="$scratch/$label.json" intake="$scratch/$label"
    local execution operation task worker_filter dispatch_filter
    local execution_status='identity_unavailable' tasks_status='identity_unavailable'
    local task_status='identity_unavailable' operation_status='identity_unavailable' worker_log dispatch_log
    mkdir "$intake"
    execution="$(python -m scripts.int_hito_e03_startup execution "$subject" "$intake" "$@")" || return 1
    operation="$(python -m scripts.int_hito_e03_startup operation "$subject" "$intake" "$@")" || return 1
    if [[ -n "$execution" ]]; then
        execution_status="$(capture_resource "$api/$scope/$execution?fields=name,job,createTime,startTime,taskCount" "$intake/execution.json")"
        tasks_status="$(capture_resource "$api/$scope/$execution/tasks?pageSize=2&fields=tasks($task_fields),nextPageToken" "$intake/tasks.json")"
        task="$(python -m scripts.int_hito_e03_startup task "$subject" "$intake" "$@")" || return 1
        if [[ "$task" == "$scope/$execution/tasks/"* ]]; then
            task_status="$(capture_resource "$api/$task?fields=$task_fields" "$intake/task.json")"
        fi
    fi
    if [[ "$operation" =~ ^projects/(clipforgebeta2|816643438938)/locations/us-central1/operations/[a-z0-9-]{8,80}$ ]]; then
        # Metadata and response are protobuf Any. Fetch the exact operation
        # without a nested field mask and publish only validated names.
        operation_status="$(capture_resource "$api/$operation" "$intake/operation.json")"
    fi
    worker_filter="$(python -m scripts.int_hito_e03_startup worker-filter "$subject" "$intake" "$@")" || return 1
    dispatch_filter="$(python -m scripts.int_hito_e03_startup dispatch-filter "$subject" "$intake" "$@")" || return 1
    worker_log="$(capture_log "$worker_filter" "$intake/worker-log.json")"
    dispatch_log="$(capture_log "$dispatch_filter" "$intake/dispatch-log.json")"
    jq -n --arg execution "$execution_status" --arg tasks "$tasks_status" --arg task "$task_status" \
        --arg operation "$operation_status" --arg worker "$worker_log" --arg dispatch "$dispatch_log" \
        '{execution:$execution,tasks:$tasks,task:$task,operation:$operation,worker_log:$worker,dispatch_log:$dispatch}' \
        > "$intake/http.json" || return 1
    python -m scripts.int_hito_e03_startup summarize "$subject" "$intake" "$@" > "$scratch/$label-summary.json"
}

status='measured'
if ! jq -e --arg commit "$GITHUB_SHA" 'select(.commit == $commit and .phase == "e03" and .status == "passed") | .startup_subject' \
    "$reports/browser-e03.json" > "$scratch/current.json" 2>"$scratch/current.err"; then
    status='receipt_unavailable'
elif ! collect_case current >"$scratch/current.log" 2>>"$scratch/current.err"; then
    status='diagnostic_unavailable'
fi
if [[ "$status" != measured ]]; then
    printf '%s\n' 'null' > "$scratch/current-summary.json"
fi

prior="$DELIVERY_DIR/e03-baseline/browser-e02.json"
prior_status='pinned_artifact_mismatch'
if [[ -f "$prior" && ! -L "$prior" ]] &&
    printf '%s  %s\n' '286299f3d9c4ed89798eb04c2b539257cd49da3c0b773d6953fe509144cc6ecd' "$prior" | sha256sum --check --status &&
    jq -e 'select(.commit == "a0d5a7c83f7c93f9c71136e054c7dde73c5b05ca" and .phase == "e02" and .status == "passed") | .startup_subject' \
        "$prior" > "$scratch/reference.json" 2>"$scratch/reference.err"; then
    prior_status='metadata_rechecked'
    if ! collect_case reference --reference >"$scratch/reference.log" 2>>"$scratch/reference.err"; then
        prior_status='diagnostic_unavailable'
    fi
fi
if [[ "$prior_status" != metadata_rechecked ]]; then
    printf '%s\n' 'null' > "$scratch/reference-summary.json"
fi
unset access

jq -n --arg commit "$GITHUB_SHA" --arg status "$status" --arg prior_status "$prior_status" \
    --slurpfile current "$scratch/current-summary.json" --slurpfile prior "$scratch/reference-summary.json" \
    '{schema:"clipforge-int-e03-worker-startup-1",commit:$commit,status:$status,current_e03:$current[0],
      reference_e02:{run_id:"46180247040",artifact_id:"15277508441",status:$prior_status,subject:$prior[0]},
      clocks:{wall:"UTC signed offsets across PostgreSQL, Cloud Run and the worker process",
      process:"In-process Python monotonic durations",wrapper:"Shell body and immediately before exec; earlier platform stages remain separate",
      cloud_log:"Event timestamp and log receipt are separate",
      reference:"E02 carried one task without retries; E02 and E03 are distinct workloads, not a performance pair"}}' \
    > "$reports/e03-worker-startup.json"

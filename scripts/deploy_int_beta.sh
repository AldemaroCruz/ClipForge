#!/usr/bin/env bash
set -euo pipefail
shopt -s inherit_errexit
umask 077

[[ "$GITHUB_WORKFLOW_REF" == 'AldemaroCruz/ClipForge/.github/workflows/int-hito-b.yml@refs/heads/ci/bootstrap-sec03' ]]
[[ "$GITHUB_SHA" =~ ^[a-f0-9]{40}$ && "$GITHUB_SHA" == "$APPROVED_COMMIT" ]]
[[ "$DELIVERY_DIR" == "$RUNNER_TEMP"/clipforge-beta-deploy.* && -d "$DELIVERY_DIR" ]]
[[ "${INT_ADOPT_WORKER_PROFILE:-false}" != true ]]

reports="$DELIVERY_DIR/reports"
project=clipforgebeta2
region=us-central1
frontend=clipforge-int-beta
api=clipforge-int-beta-api
migrator=clipforge-int-beta-migrate
public=https://clipforge-int-beta-816643438938.us-central1.run.app
private=https://clipforge-int-beta-api-816643438938.us-central1.run.app
export TF_IN_AUTOMATION=1 TF_INPUT=0
export TF_VAR_source_revision="$GITHUB_SHA"
TF_VAR_web_image="$(jq -er '.images.web.image' "$reports/candidate.json")"
TF_VAR_worker_image="$(jq -er '.images.worker.image' "$reports/candidate.json")"
export TF_VAR_web_image TF_VAR_worker_image

editorial_model="${INT_EDITORIAL_OPENAI_MODEL:-}"
editorial_credential_version="${INT_EDITORIAL_OPENAI_KEY_VERSION:-}"
TF_VAR_editorial_provider=null
if [[ -n "$editorial_model" || -n "$editorial_credential_version" ]]; then
    [[ "$editorial_model" =~ ^[A-Za-z0-9][A-Za-z0-9._:/-]{0,119}$ ]]
    [[ "$editorial_credential_version" =~ ^[1-9][0-9]{0,9}$ ]]
    TF_VAR_editorial_provider="$(jq -nc --arg model "$editorial_model" --arg version "$editorial_credential_version" \
        '{model:$model,credential_version:$version}')"
fi
export TF_VAR_editorial_provider

tf() { terraform -chdir=infra/gcp/int-beta "$@"; }
run() { gcloud run "$@" --project "$project" --region "$region" --quiet; }

apply_beta() {
    local public_enabled="$1" nonce="$2" name="$3" plan reuse=0
    plan="$DELIVERY_DIR/$name.tfplan"
    if [[ -f "$reports/previous-live.json" ]]; then
        reuse="$(jq -er '.worker_reuse_seconds // 0 | select(. == 0 or . == 12)' "$reports/previous-live.json")"
    fi
    tf plan -input=false -lock-timeout=300s -no-color -out "$plan" \
        -var "serve_public=$public_enabled" -var "acceptance_nonce=$nonce" -var "worker_reuse_seconds=$reuse" || return
    tf show -json "$plan" | python -m scripts.int_hito_b_delivery plan "$reports/$name-plan.json" || return
    tf apply -input=false -lock-timeout=300s -no-color "$plan"
}

publish_beta() {
    local target image raw digest
    python -m scripts.int_hito_b_delivery registry-auth "$DELIVERY_DIR/registry.json"
    trap 'rm -f -- "$DELIVERY_DIR/registry.json"' EXIT
    mkdir "$DELIVERY_DIR/skopeo-tmp"
    skopeo() {
        docker run --rm --pull never --read-only --cap-drop ALL --security-opt no-new-privileges \
            --tmpfs /tmp:rw,nosuid,nodev,noexec,size=128m --user "$(id -u):$(id -g)" \
            -v "$DELIVERY_DIR:/private" "$SKOPEO_IMAGE" --tmpdir /private/skopeo-tmp "$@"
    }
    for target in web worker; do
        image="$(jq -er --arg target "$target" '.images[$target].image' "$reports/candidate.json")"
        [[ "$image" =~ ^us-central1-docker\.pkg\.dev/clipforgebeta2/clipforge-int/beta-$target@sha256:[a-f0-9]{64}$ ]]
        skopeo copy --preserve-digests --authfile /private/registry.json "oci-archive:/private/images/$target.tar" "docker://$image"
        raw="$DELIVERY_DIR/$target-manifest.json"
        skopeo inspect --raw --authfile /private/registry.json "docker://$image" > "$raw"
        digest="$(sha256sum "$raw" | cut -d ' ' -f 1)"
        [[ "$image" == *"@sha256:$digest" ]]
    done
}

verify_revision() {
    local service="$1" revision image url="$2" description active
    description="$(run services describe "$service" --format=json)"
    jq -e --arg url "$url" '(.metadata.annotations["run.googleapis.com/urls"] | fromjson | index($url)) != null' \
        <<< "$description" > /dev/null
    revision="$(jq -er '.status.latestReadyRevisionName' <<< "$description")"
    [[ "$revision" =~ ^$service-[a-z0-9-]+$ ]]
    image="$(run revisions describe "$revision" --format='value(status.imageDigest)')"
    [[ "$image" == "$TF_VAR_web_image" ]]
    active="$(jq -er '[.status.traffic[] | select(.percent == 100)] | select(length == 1) | .[0].revisionName' \
        <<< "$description")"
    [[ "$active" == "$revision" ]]
    printf '%s\n' "$revision"
}

capture_rollout() {
    local phase="$1" worker_spec worker_configuration worker_editorial api_daily_limit migrator_image
    FRONTEND_REVISION="$(verify_revision "$frontend" "$public")"
    API_REVISION="$(verify_revision "$api" "$private")"
    worker_spec="$(run jobs describe clipforge-int-worker --format='json(metadata.generation,spec.template.spec)')"
    [[ "$(jq -er '.spec.template.spec.template.spec.containers[0].image' <<< "$worker_spec")" == "$TF_VAR_worker_image" ]]
    worker_configuration="$(jq -ec '{
        generation: (.metadata.generation | tonumber),
        task_count: (.spec.template.spec.taskCount // 1),
        parallelism: (.spec.template.spec.parallelism // 1),
        timeout_seconds: (.spec.template.spec.template.spec.timeoutSeconds | tonumber),
        max_retries: .spec.template.spec.template.spec.maxRetries,
        cpu: .spec.template.spec.template.spec.containers[0].resources.limits.cpu,
        memory: .spec.template.spec.template.spec.containers[0].resources.limits.memory
    }' <<< "$worker_spec")"
    worker_editorial="$(editorial_settings <<< "$worker_spec")"
    if [[ -n "$editorial_model" ]]; then
        api_daily_limit="$(run revisions describe "$API_REVISION" --format='json(spec.containers)' |
            jq -er '.spec.containers[0].env[] | select(.name == "CLIPFORGE_AI_DAILY_LIMIT") | .value | tonumber')"
        [[ "$api_daily_limit" == 100 ]]
        jq -e --arg model "$editorial_model" '.provider == "openai" and .model == $model and .daily_limit == 100' \
            <<< "$worker_editorial" > /dev/null
        worker_editorial="$(jq -c --argjson limit "$api_daily_limit" '. + {api_daily_limit: $limit}' <<< "$worker_editorial")"
    fi
    migrator_image="$(run jobs describe "$migrator" --format='value(spec.template.spec.template.spec.containers[0].image)')"
    [[ "$migrator_image" == "$TF_VAR_web_image" ]]
    jq -n --arg commit "$GITHUB_SHA" --arg frontend "$FRONTEND_REVISION" --arg api "$API_REVISION" \
        --arg public_url "$public" --arg api_url "$private" --arg web "$TF_VAR_web_image" \
        --arg worker "$TF_VAR_worker_image" --arg migrator "$migrator_image" \
        --arg utc "$(date -u +%FT%TZ)" --argjson worker_configuration "$worker_configuration" \
        --argjson editorial "$worker_editorial" \
        '{commit:$commit,frontend_revision:$frontend,api_revision:$api,public_url:$public_url,api_url:$api_url,
          web_image:$web,worker_image:$worker,migrator_image:$migrator,observed_utc:$utc,
          worker_configuration:$worker_configuration,editorial:$editorial}' \
        > "$reports/$phase-rollout.json"
}

editorial_settings() {
    jq -ec '
        [.spec.template.spec.template.spec.containers[0].env[]?] |
        def val($name): map(select(.name == $name)) | .[0].value;
        {
            provider: (val("CLIPFORGE_AI_PROVIDER") // "disabled"),
            model: (val("CLIPFORGE_AI_MODEL") // ""),
            timeout: (val("CLIPFORGE_AI_TIMEOUT_SECONDS") // ""),
            daily_limit: ((val("CLIPFORGE_AI_DAILY_LIMIT") // "10") | tonumber),
            key_version: (map(select(.name == "OPENAI_API_KEY")) | .[0].valueFrom.secretKeyRef.key // "")
        } |
        select(.provider == "disabled" or (.provider == "openai" and
            (.model | test("^[A-Za-z0-9][A-Za-z0-9._:/-]{0,119}$")) and
            (.daily_limit >= 1 and .daily_limit <= 100 and .daily_limit == (.daily_limit | floor)) and
            (.key_version | test("^[1-9][0-9]{0,9}$")) and (.timeout | test("^[0-9]{2,3}$"))))
        '
}

capture_previous() {
    local version front previous_api worker_spec worker worker_editorial migrator_image recovery_worker migrator_source
    if ! version="$(curl --silent --fail --max-time 10 "$public/environment" |
        jq -er 'select(.environment == "INT") | .revision')"; then
        return 0
    fi
    [[ "$version" =~ ^[a-f0-9]{40}$ ]]
    front="$(run services describe "$frontend" --format=json |
        jq -er '.status.traffic[] | select(.percent == 100) | .revisionName')"
    previous_api="$(run services describe "$api" --format=json |
        jq -er '.status.traffic[] | select(.percent == 100) | .revisionName')"
    worker_spec="$(run jobs describe clipforge-int-worker --format='json(spec.template.spec.template.spec.containers)')"
    worker="$(jq -er '.spec.template.spec.template.spec.containers[0].image' <<< "$worker_spec")"
    worker_editorial="$(editorial_settings <<< "$worker_spec")"
    recovery_worker="$(jq -ec '.spec.template.spec.template.spec.containers[0] | {
        worker_source: ([.env[] | select(.name == "CLIPFORGE_REVISION")][0].value | select(test("^[a-f0-9]{40}$"))),
        worker_cpu: (.resources.limits.cpu | select(. == "2" or . == "4")),
        worker_memory: (.resources.limits.memory | select(. == "4Gi")),
        worker_reuse_seconds: (([.env[]? | select(.name == "CLIPFORGE_INT_WORKER_REUSE_SECONDS")][0].value // "0")
          | tonumber | select(. == 0 or . == 12))
    }' <<< "$worker_spec")"
    migrator_image="$(run jobs describe "$migrator" --format='value(spec.template.spec.template.spec.containers[0].image)')"
    migrator_source="$(run jobs describe "$migrator" --format='json(spec.template.spec.template.spec.containers)' |
        jq -er '.spec.template.spec.template.spec.containers[0].env[] | select(.name == "CLIPFORGE_REVISION") |
                .value | select(test("^[a-f0-9]{40}$"))')"
    [[ "$front" =~ ^clipforge-int-beta-[0-9][0-9a-z-]+$ &&
       "$previous_api" =~ ^clipforge-int-beta-api-[0-9][0-9a-z-]+$ &&
       "$migrator_image" =~ ^us-central1-docker\.pkg\.dev/clipforgebeta2/clipforge-int/beta-web@sha256:[a-f0-9]{64}$ &&
       "$worker" =~ ^us-central1-docker\.pkg\.dev/clipforgebeta2/clipforge-int/beta-worker@sha256:[a-f0-9]{64}$ ]]
    jq -n --arg commit "$version" --arg frontend "$front" --arg api "$previous_api" --arg worker "$worker" \
        --arg migrator "$migrator_image" --arg migrator_source "$migrator_source" \
        --argjson editorial "$worker_editorial" --argjson worker_settings "$recovery_worker" \
        '{commit:$commit,frontend_revision:$frontend,api_revision:$api,worker_image:$worker,
          migrator_image:$migrator,migrator_source:$migrator_source,editorial:$editorial} + $worker_settings' \
        > "$reports/previous-live.json"
}

restore_previous() {
    local previous="$reports/previous-live.json" version front previous_api worker provider model key_version timeout daily_limit migrator_image
    local keep_public="${1:-false}"
    local worker_source worker_cpu worker_memory migrator_source reuse traffic_restored=false
    local -a editorial_options
    version="$(jq -er '.commit' "$previous")" || return
    front="$(jq -er '.frontend_revision' "$previous")" || return
    previous_api="$(jq -er '.api_revision' "$previous")" || return
    worker="$(jq -er '.worker_image' "$previous")" || return
    worker_source="$(jq -er '.worker_source' "$previous")" || return
    worker_cpu="$(jq -er '.worker_cpu' "$previous")" || return
    worker_memory="$(jq -er '.worker_memory' "$previous")" || return
    reuse="$(jq -er '.worker_reuse_seconds // 0 | select(. == 0 or . == 12)' "$previous")" || return
    migrator_image="$(jq -er '.migrator_image' "$previous")" || return
    migrator_source="$(jq -er '.migrator_source' "$previous")" || return
    provider="$(jq -er '.editorial.provider' "$previous")" || return
    if [[ "$provider" == openai ]]; then
        model="$(jq -er '.editorial.model' "$previous")" || return
        key_version="$(jq -er '.editorial.key_version' "$previous")" || return
        timeout="$(jq -er '.editorial.timeout' "$previous")" || return
        daily_limit="$(jq -er '.editorial.daily_limit' "$previous")" || return
        editorial_options=(
            --update-env-vars "CLIPFORGE_REVISION=$worker_source,CLIPFORGE_AI_PROVIDER=openai,CLIPFORGE_AI_MODEL=$model,CLIPFORGE_AI_CONFIG_REVISION=$key_version,CLIPFORGE_AI_TIMEOUT_SECONDS=$timeout,CLIPFORGE_AI_DAILY_LIMIT=$daily_limit"
            --update-secrets "OPENAI_API_KEY=clipforge-int-openai-key:$key_version"
        )
    else
        editorial_options=(
            --update-env-vars "CLIPFORGE_REVISION=$worker_source,CLIPFORGE_AI_PROVIDER=disabled"
            --remove-env-vars CLIPFORGE_AI_MODEL,CLIPFORGE_AI_CONFIG_REVISION,CLIPFORGE_AI_TIMEOUT_SECONDS,CLIPFORGE_AI_DAILY_LIMIT
            --remove-secrets OPENAI_API_KEY
        )
    fi
    if [[ "$keep_public" == false ]]; then
        run services update "$frontend" --invoker-iam-check || return
    fi
    if [[ -n "${INT_PROGRESSIVE_ACCEPTANCE:-}${INT_F01_ACCEPTANCE:-}" && "$keep_public" == true ]]; then
        # Stop admission of new progressive work while the compatible worker
        # drains existing attempts. C05 can serve the verified earlier files.
        run services update-traffic "$api" --to-revisions "$previous_api=100" || return
        run services update-traffic "$frontend" --to-revisions "$front=100" || return
        traffic_restored=true
        wait_for_public_revision "$version" || return
        if [[ "$(run jobs describe clipforge-int-worker --format='value(spec.template.spec.template.spec.containers[0].image)')" == "$TF_VAR_worker_image" ]]; then
            local drain=--freeze-progressive-for-rollback
            if [[ -n "${INT_F01_ACCEPTANCE:-}" ]]; then
                drain=--freeze-person-follow-for-rollback
            fi
            run jobs execute clipforge-int-worker --wait --tasks=1 --args="-m,app.cloud.worker,$drain" || return
        fi
    fi
    run jobs update clipforge-int-worker --image "$worker" --cpu "$worker_cpu" --memory "$worker_memory" "${editorial_options[@]}" || return
    set_worker_reuse "$reuse" || return
    if [[ "$traffic_restored" == false ]]; then
        run services update-traffic "$api" --to-revisions "$previous_api=100" || return
        run services update-traffic "$frontend" --to-revisions "$front=100" || return
    fi
    run jobs update "$migrator" --image "$migrator_image" --update-env-vars "CLIPFORGE_REVISION=$migrator_source" || return
    if [[ "$keep_public" == false ]]; then
        run services update "$frontend" --no-invoker-iam-check || return
    fi
    wait_for_public_revision "$version"
}

wait_for_public_revision() {
    local version="$1" deadline=$((SECONDS + 1200))
    while (( SECONDS < deadline )); do
        if curl --silent --fail --max-time 10 "$public/health" | jq -e '.status == "ok"' >/dev/null &&
            curl --silent --fail --max-time 10 "$public/environment" |
                jq -e --arg version "$version" '.revision == $version' >/dev/null; then
            return 0
        fi
        sleep 12
    done
    printf '%s\n' 'The prior revision did not become healthy after restoring traffic.' >&2
    return 1
}

create_voice_fixture() {
    local speech
    speech='En Guatemala los vecinos recuperaron un huerto comunitario. Empezaron guardando semillas de maíz de varios colores. Luego compartieron turnos para regar y aprender de la cosecha. Un año después, el grupo enseñó a otras escuelas a conservar semillas y a cultivar en espacios pequeños. La lección es clara: cuidar la tierra funciona mejor cuando todos comparten lo que aprenden.'
    espeak-ng -v es -s 148 -w "$DELIVERY_DIR/voice.wav" "$speech $speech"
}

create_fixture() {
    create_voice_fixture
    ffmpeg -hide_banner -loglevel error -nostdin \
        -f lavfi -i 'testsrc2=size=1280x720:rate=24' -stream_loop -1 -i "$DELIVERY_DIR/voice.wav" \
        -t 120 -c:v libx264 -preset veryfast -pix_fmt yuv420p -threads 2 \
        -b:v 3000k -minrate 3000k -maxrate 3000k -bufsize 6000k -x264-params nal-hrd=cbr \
        -c:a aac -b:a 96k -movflags +faststart "$DELIVERY_DIR/fixture.mp4"
    [[ "$(stat -c %s "$DELIVERY_DIR/fixture.mp4")" -gt 8388608 ]]
}

create_framing_fixture() {
    local colors
    create_voice_fixture
    colors="color=black:s=1280x720:r=24,drawbox=x=0:y=0:w=420:h=360:c=red:t=fill"
    colors+=",drawbox=x=420:y=0:w=440:h=360:c=green:t=fill,drawbox=x=860:y=0:w=420:h=360:c=blue:t=fill"
    colors+=",drawbox=x=0:y=360:w=420:h=360:c=yellow:t=fill,drawbox=x=420:y=360:w=440:h=360:c=magenta:t=fill"
    colors+=",drawbox=x=860:y=360:w=420:h=360:c=cyan:t=fill"
    ffmpeg -hide_banner -loglevel error -nostdin \
        -f lavfi -i "$colors" -stream_loop -1 -i "$DELIVERY_DIR/voice.wav" \
        -t 120 -c:v libx264 -preset veryfast -pix_fmt yuv420p -threads 2 \
        -b:v 2800k -minrate 2800k -maxrate 2800k -bufsize 5600k -x264-params nal-hrd=cbr \
        -c:a aac -b:a 96k -movflags +faststart "$DELIVERY_DIR/framing.mp4"
}

create_zip_fixture() {
    create_voice_fixture
    ffmpeg -hide_banner -loglevel error -nostdin \
        -f lavfi -i 'testsrc2=size=720x1280:rate=24,noise=alls=38:allf=t+u:all_seed=613' \
        -stream_loop -1 -i "$DELIVERY_DIR/voice.wav" -t 240 \
        -c:v libx264 -preset ultrafast -pix_fmt yuv420p -threads 4 \
        -b:v 4500k -maxrate 5600k -bufsize 11200k -c:a aac -b:a 96k -movflags +faststart "$DELIVERY_DIR/archive.mp4"
}

create_capacity_fixtures() {
    local minutes
    mkdir "$DELIVERY_DIR/capacity"
    for minutes in 3 5 10 20; do
        ffmpeg -hide_banner -loglevel error -nostdin \
            -f lavfi -i 'testsrc2=size=854x480:rate=24' -stream_loop -1 -i "$DELIVERY_DIR/voice.wav" \
            -t "$((minutes * 60))" -c:v libx264 -preset ultrafast -pix_fmt yuv420p -threads 2 \
            -b:v 1300k -minrate 1300k -maxrate 1300k -bufsize 2600k -x264-params nal-hrd=cbr \
            -c:a aac -b:a 96k -movflags +faststart "$DELIVERY_DIR/capacity/${minutes}m.mp4"
    done
    ffmpeg -hide_banner -loglevel error -nostdin -f lavfi \
        -i 'testsrc2=size=1280x720:rate=24,noise=alls=24:allf=t+u:all_seed=613' \
        -stream_loop -1 -i "$DELIVERY_DIR/voice.wav" -t 1200 \
        -c:v libx264 -preset ultrafast -pix_fmt yuv420p -threads 4 \
        -b:v 14000k -maxrate 16000k -bufsize 28000k -x264-params 'nal-hrd=none' \
        -c:a aac -b:a 96k -movflags +faststart "$DELIVERY_DIR/capacity/large.mp4"
    python - "$DELIVERY_DIR/capacity/precise.mp4" "$DELIVERY_DIR/voice.wav" <<'PY'
from pathlib import Path
import sys
from tests.test_hito_c_cuts import make_fixture

make_fixture(Path(sys.argv[1]), voice=Path(sys.argv[2]))
PY
}

capacity_acceptance() {
    local phase="$1" report prior="" state="$DELIVERY_DIR/capacity-private.json"
    local -a evidence_args=() checkpoint_args=()
    case "$phase" in
        setup) report="$reports/browser-capacity-setup.json" ;;
        load)
            create_capacity_fixtures
            report="$reports/browser-capacity-load.json"
            prior="$reports/browser-capacity-setup.json"
            ;;
        cuts)
            report="$reports/browser-capacity-cuts.json"
            prior="$reports/browser-capacity-load.json"
            ;;
        editorial)
            report="$reports/browser-capacity.json"
            prior="$reports/browser-capacity-cuts.json"
            ;;
        cleanup)
            [[ -f "$state" ]] || return 0
            report="$reports/browser-capacity-cleanup.json"
            ;;
    esac
    if [[ -n "$prior" ]]; then
        checkpoint_args=(--prior-report "$prior")
    fi
    if [[ -n "${INT_EDITORIAL_CAPACITY_REPORT:-}" ]]; then
        [[ "$INT_EDITORIAL_CAPACITY_REPORT" == "$reports/prior-provider-capacity.json" ]]
        if [[ "$phase" == editorial ]]; then
            evidence_args=(--reuse-provider-report "$INT_EDITORIAL_CAPACITY_REPORT")
        fi
    fi
    env -u CLOUDSDK_AUTH_ACCESS_TOKEN -u GOOGLE_OAUTH_ACCESS_TOKEN \
        -u GOOGLE_APPLICATION_CREDENTIALS -u CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE \
        python -m scripts.int_hito_b_capacity_browser --commit "$GITHUB_SHA" \
        --frontend-revision "$FRONTEND_REVISION" --api-revision "$API_REVISION" \
        --editorial-model "$editorial_model" --fixture-dir "$DELIVERY_DIR/capacity" \
        --precise-fixture "$DELIVERY_DIR/capacity/precise.mp4" \
        --large-fixture "$DELIVERY_DIR/capacity/large.mp4" \
        --phase "$phase" --state "$state" --report "$report" \
        "${checkpoint_args[@]}" "${evidence_args[@]}"
}

load_replacement_rollout() {
    local rollout="$reports/after-rollout.json"
    [[ -f "$rollout" && ! -L "$rollout" ]]
    jq -e --arg commit "$GITHUB_SHA" --arg web "$TF_VAR_web_image" --arg worker "$TF_VAR_worker_image" \
        '.commit == $commit and .web_image == $web and .worker_image == $worker' "$rollout" >/dev/null
    FRONTEND_REVISION="$(jq -er '.frontend_revision' "$rollout")"
    API_REVISION="$(jq -er '.api_revision' "$rollout")"
}

browser_acceptance() {
    local phase="$1"
    shift
    env -u CLOUDSDK_AUTH_ACCESS_TOKEN -u GOOGLE_OAUTH_ACCESS_TOKEN \
        -u GOOGLE_APPLICATION_CREDENTIALS -u CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE \
        python -m scripts.int_hito_b_browser "$phase" --commit "${BROWSER_EXPECTED_COMMIT:-$GITHUB_SHA}" \
        --frontend-revision "${BROWSER_EXPECTED_FRONTEND:-$FRONTEND_REVISION}" \
        --api-revision "${BROWSER_EXPECTED_API:-$API_REVISION}" \
        --editorial-model "$editorial_model" --state "$DELIVERY_DIR/browser-private.json" \
        --report "$reports/browser-$phase.json" "$@"
}

browser_on_rollout() {
    local receipt="$1"
    shift
    BROWSER_EXPECTED_COMMIT="$(jq -er '.commit' "$receipt")" \
    BROWSER_EXPECTED_FRONTEND="$(jq -er '.frontend_revision' "$receipt")" \
    BROWSER_EXPECTED_API="$(jq -er '.api_revision' "$receipt")" browser_acceptance "$@"
}

create_d01_fixture() {
    local row words offset duration speech wav filter inputs index
    local -a rows media
    mapfile -t rows < <(python -m app.topic_fixture | jq -c '.[]')
    [[ "${#rows[@]}" -eq 9 ]]
    media=(-f lavfi -i 'color=c=0x223448:s=640x360:r=24' -f lavfi -i 'anullsrc=r=22050:cl=mono')
    filter="[1:a]atrim=duration=1200[base];"
    inputs="[base]"
    index=2
    for row in "${rows[@]}"; do
        words="$(jq -er '.text' <<< "$row")"
        offset="$(jq -er '.start*1000|round' <<< "$row")"
        duration="$(jq -er '.end-.start' <<< "$row")"
        wav="$DELIVERY_DIR/topic-$index.wav"
        printf '%s\n' "$words" | espeak-ng --stdin -v es -s 155 -w "$wav"
        speech="$(ffprobe -v error -show_entries format=duration -of csv=p=0 "$wav")"
        jq -ne --argjson speech "$speech" --argjson duration "$duration" \
            '$speech > 0 and $speech <= $duration' >/dev/null
        media+=(-i "$wav")
        filter+="[$index:a]aformat=sample_rates=22050:channel_layouts=mono,adelay=$offset[voice$index];"
        inputs+="[voice$index]"
        index=$((index + 1))
    done
    filter+="$inputs""amix=inputs=$((index - 1)):duration=first:normalize=0[audio]"
    ffmpeg -hide_banner -loglevel error -nostdin "${media[@]}" -filter_complex "$filter" \
        -map 0:v:0 -map '[audio]' -t 1200 -c:v libx264 -preset ultrafast -crf 26 \
        -pix_fmt yuv420p -threads 2 -c:a aac -b:a 48k -movflags +faststart "$DELIVERY_DIR/topic.mp4"
}

prepare_caption_fixture() {
    local phase="${1:-caption-color-prepare}" previous="$reports/previous-live.json"
    local state="$DELIVERY_DIR/browser-private.json" owner job source_sha video replay flag=""
    if [[ "$phase" == d01-prepare || "$phase" == d03-prepare ]]; then
        create_d01_fixture
        video="$DELIVERY_DIR/topic.mp4"
        flag=",--topic"
        if [[ -n "${INT_D01_PROVIDER_EVIDENCE:-}" ]]; then
            replay="$(jq -ec '.replay' "$INT_D01_PROVIDER_EVIDENCE" | base64 -w0 | tr '/+' '_-')"
            [[ "$replay" =~ ^[A-Za-z0-9_-]{1,2048}={0,2}$ ]]
            flag+=",--replay=$replay"
        fi
    else
        create_framing_fixture
        video="$DELIVERY_DIR/framing.mp4"
    fi
    source_sha="$(sha256sum "$video" | cut -d ' ' -f 1)"
    [[ "$source_sha" =~ ^[a-f0-9]{64}$ ]]
    if [[ -n "${replay:-}" ]]; then
        [[ "$source_sha" == "$(jq -er '.replay.video_sha256' "$INT_D01_PROVIDER_EVIDENCE")" ]]
    fi
    browser_on_rollout "$previous" "$phase" --video "$video"
    owner="$(jq -er '.owner_id | select(test("^[a-f0-9]{32}$"))' "$state")"
    job="$(jq -er '.job_id | select(test("^[a-f0-9]{32}$"))' "$state")"
    : > "$DELIVERY_DIR/focused-promoting"
    # The accepted HTTP revisions keep serving the same tenant-isolated API.
    # The new image adds the private seed command to the existing worker.
    run jobs update clipforge-int-worker --image "$TF_VAR_worker_image" \
        --update-env-vars "CLIPFORGE_REVISION=$GITHUB_SHA"
    run jobs execute clipforge-int-worker --wait --tasks=1 \
        --args="-m,app.cloud.caption_color_fixture,$owner,$job,$source_sha$flag"
}

caption_color_acceptance() {
    verify_focused_baseline caption-color "$INT_CAPTION_COLOR_ACCEPTANCE"
    prepare_caption_fixture
    browser_on_rollout "$reports/previous-live.json" caption-color-baseline
    apply_beta true "run-$GITHUB_RUN_ID-a$GITHUB_RUN_ATTEMPT" replacement
    capture_rollout after
    browser_acceptance caption-color
}

mixed_zip_acceptance() {
    verify_focused_baseline mixed-zip "$INT_MIXED_ZIP_ACCEPTANCE"
    prepare_caption_fixture
    apply_beta true "run-$GITHUB_RUN_ID-a$GITHUB_RUN_ATTEMPT" replacement
    capture_rollout after
    browser_acceptance mixed-zip
}

d01_acceptance() {
    local -a options=()
    verify_focused_baseline d01 "$INT_D01_ACCEPTANCE"
    if [[ -n "${INT_D01_PROVIDER_EVIDENCE:-}" ]]; then
        [[ "$INT_D01_PROVIDER_EVIDENCE" == "$reports/d01-provider-baseline.json" &&
            -f "$INT_D01_PROVIDER_EVIDENCE" && ! -L "$INT_D01_PROVIDER_EVIDENCE" ]]
        jq -e --arg commit "$GITHUB_SHA" '.schema == "clipforge-int-d01-provider-continuation-1" and
            .status == "passed" and .target_commit == $commit and .evidence.run_id == "46116426162"' \
            "$INT_D01_PROVIDER_EVIDENCE" >/dev/null
        options=(--d01-provider-evidence "$INT_D01_PROVIDER_EVIDENCE")
    fi
    prepare_caption_fixture d01-prepare
    apply_beta true "run-$GITHUB_RUN_ID-a$GITHUB_RUN_ATTEMPT" replacement
    capture_rollout after
    jq -e '.worker_configuration.cpu == "4" and .worker_configuration.memory == "4Gi" and
        .editorial.daily_limit == 100 and .editorial.api_daily_limit == 100' \
        "$reports/after-rollout.json" > /dev/null
    browser_acceptance d01 "${options[@]}"
}

download_natural_fixture() {
    local audio="$1" source="$2" digest="$3"
    curl --silent --show-error --fail --location --proto '=https' --proto-redir '=https' \
        --max-time 120 --max-filesize 12582912 --output "$audio" "$source"
    [[ "$(stat -c %s "$audio")" == 10336426 && "$(sha256sum "$audio" | cut -d ' ' -f 1)" == "$digest" ]]
}

d02_fixture() {
    local audio="$DELIVERY_DIR/chapter.mp3" video="$DELIVERY_DIR/transcript.mp4"
    local source=https://archive.org/download/donquijote_2507_librivox/donquijote_008_cervantes_64kb.mp3
    local digest=8fa9d75f7a16b8be5f4b5c60f0b73438fd7abfe0408a12d4b3090f982eff1587
    download_natural_fixture "$audio" "$source" "$digest"
    ffmpeg -hide_banner -loglevel error -nostdin -f lavfi -i 'color=c=0x223448:s=640x360:r=24' \
        -i "$audio" -map 0:v:0 -map 1:a:0 -map_metadata -1 -t 1200 -c:v libx264 -preset ultrafast \
        -crf 26 -threads 2 -pix_fmt yuv420p -c:a aac -b:a 64k -movflags +faststart "$video"
    jq -n --arg source "$source" --arg audio_sha "$digest" \
        --arg video_sha "$(sha256sum "$video" | cut -d ' ' -f 1)" \
        '{source_url:$source,audio_sha256:$audio_sha,video_sha256:$video_sha,duration_seconds:1200,
          type:"natural_speech",reader:"Lu",catalog:"LibriVox · Don Quijote, capítulo VIII",
          license:"Public Domain Mark 1.0"}' > "$reports/d02-source.json"
}

d02_acceptance() {
    verify_focused_baseline d02 "$INT_D02_ACCEPTANCE"
    d02_fixture
    local video="$DELIVERY_DIR/transcript.mp4"
    browser_on_rollout "$reports/previous-live.json" d02-prepare --video "$video"
    : > "$DELIVERY_DIR/focused-promoting"
    run jobs update clipforge-int-worker --image "$TF_VAR_worker_image" \
        --update-env-vars "CLIPFORGE_REVISION=$GITHUB_SHA"
    apply_beta true "run-$GITHUB_RUN_ID-a$GITHUB_RUN_ATTEMPT" replacement
    capture_rollout after
    jq -e '.worker_configuration.cpu == "4" and .worker_configuration.memory == "4Gi" and
        .editorial.daily_limit == 100 and .editorial.api_daily_limit == 100' \
        "$reports/after-rollout.json" > /dev/null
    browser_acceptance d02 --video "$video"
}

d03_acceptance() {
    verify_focused_baseline d03 "$INT_D03_ACCEPTANCE"
    prepare_caption_fixture d03-prepare
    apply_beta true "run-$GITHUB_RUN_ID-a$GITHUB_RUN_ATTEMPT" replacement
    capture_rollout after
    jq -e '.worker_configuration.cpu == "4" and .worker_configuration.memory == "4Gi" and
        .editorial.daily_limit == 100 and .editorial.api_daily_limit == 100' \
        "$reports/after-rollout.json" > /dev/null
    browser_acceptance d03
}

e01_acceptance() {
    verify_focused_baseline e01 "$INT_E01_ACCEPTANCE"
    d02_fixture
    # Keep the unchanged D02 waveforms and a continuous window around each edge.
    ffmpeg -hide_banner -loglevel error -nostdin -ss 1097.980 -i "$DELIVERY_DIR/chapter.mp3" \
        -t 4 -vn -ac 1 -ar 16000 -c:a pcm_s16le "$reports/e01-d02-original-start.wav"
    ffmpeg -hide_banner -loglevel error -nostdin -ss 1108.140 -i "$DELIVERY_DIR/chapter.mp3" \
        -t 4 -vn -ac 1 -ar 16000 -c:a pcm_s16le "$reports/e01-d02-original-end.wav"
    : > "$DELIVERY_DIR/focused-promoting"
    run jobs update clipforge-int-worker --image "$TF_VAR_worker_image" \
        --update-env-vars "CLIPFORGE_REVISION=$GITHUB_SHA"
    apply_beta true "run-$GITHUB_RUN_ID-a$GITHUB_RUN_ATTEMPT" replacement
    capture_rollout after
    jq -e '.worker_configuration.cpu == "4" and .worker_configuration.memory == "4Gi" and
        .editorial.daily_limit == 100 and .editorial.api_daily_limit == 100' \
        "$reports/after-rollout.json" > /dev/null
    browser_acceptance e01 --video "$DELIVERY_DIR/transcript.mp4"
    python -m scripts.int_hito_e01_timing "$reports/browser-e01.json" "$reports/e01-processing.json"
}

create_e02_fixture() {
    local recipe="$DELIVERY_DIR/e02-recipe.json" row words voice offset slot wav duration tempo input=1
    local filter="" tracks="[1:a]"
    local -a media=(-f lavfi -i 'color=c=0x223448:s=640x360:r=24' -f lavfi -i 'anullsrc=r=22050:cl=mono')
    python -m app.translation_fixture > "$recipe"
    jq -e '.duration == 54 and ((.speech | length) >= 6 and (.speech | length) <= 48)
        and all(.speech[]; (.language == "es" or .language == "en") and
            (.start >= 0 and .duration >= 0.2 and .duration <= 5 and .start + .duration <= 54)
            and (.text | type == "string" and length > 0 and length <= 200))' "$recipe" > /dev/null
    filter="[1:a]atrim=duration=54[base];"
    tracks="[base]"
    while IFS= read -r row; do
        words="$(jq -er '.text' <<< "$row")"
        voice="$(jq -er 'if .language == "es" then "es" else "en-us" end' <<< "$row")"
        offset="$(jq -er '(.start * 1000 | round)' <<< "$row")"
        slot="$(jq -er '.duration' <<< "$row")"
        input=$((input+1))
        wav="$DELIVERY_DIR/e02-voice-$input.wav"
        printf '%s' "$words" | espeak-ng -v "$voice" -s 166 -w "$wav" --stdin
        duration="$(ffprobe -v error -show_entries format=duration -of csv=p=0 "$wav")"
        [[ "$duration" =~ ^[0-9]+[.][0-9]+$ && "$slot" =~ ^[0-9]+([.][0-9]+)?$ ]]
        tempo="$(LC_ALL=C awk -v real="$duration" -v slot="$slot" 'BEGIN {
            value=(real > slot) ? real/(slot * 0.97) : 1.0;
            if (value > 2.0 || real <= 0) exit 2;
            printf "%.6f", value;
        }')"
        media+=(-i "$wav")
        filter+="[$input:a]atempo=$tempo,adelay=$offset[s$input];"
        tracks+="[s$input]"
    done < <(jq -c '.speech[]' "$recipe")
    filter+="$tracks""amix=inputs=$input:duration=first:normalize=0[audio]"
    ffmpeg -hide_banner -loglevel error -nostdin "${media[@]}" -filter_complex "$filter" \
        -map 0:v:0 -map '[audio]' -t 54 -map_metadata -1 -c:v libx264 -preset ultrafast -crf 26 \
        -pix_fmt yuv420p -threads 2 -c:a aac -b:a 64k -movflags +faststart "$DELIVERY_DIR/translation.mp4"
}

e02_acceptance() {
    local previous="$reports/previous-live.json" state="$DELIVERY_DIR/browser-private.json"
    local video="$DELIVERY_DIR/translation.mp4" owner job source_sha
    local provider="$reports/e02-provider-baseline.json" prep="$reports/browser-e02-reuse-prepare.json"
    local draft_id encoded_texts
    verify_focused_baseline e02 "$INT_E02_ACCEPTANCE"
    create_e02_fixture
    source_sha="$(sha256sum "$video" | cut -d ' ' -f 1)"
    jq -e --arg original "$source_sha" '.status == "passed" and .replay.video_sha256 == $original' "$provider" >/dev/null
    browser_on_rollout "$previous" e02-prepare --video "$video"
    owner="$(jq -er '.owner_id | select(test("^[a-f0-9]{32}$"))' "$state")"
    job="$(jq -er '.job_id | select(test("^[a-f0-9]{32}$"))' "$state")"
    : > "$DELIVERY_DIR/focused-promoting"
    run jobs update clipforge-int-worker --image "$TF_VAR_worker_image" \
        --update-env-vars "CLIPFORGE_REVISION=$GITHUB_SHA"
    run jobs execute clipforge-int-worker --wait --tasks=1 \
        --args="-m,app.cloud.translation_fixture,$owner,$job,$source_sha"
    apply_beta true "run-$GITHUB_RUN_ID-a$GITHUB_RUN_ATTEMPT" replacement
    capture_rollout after
    jq -e '.worker_configuration.cpu == "4" and .worker_configuration.memory == "4Gi" and
        .editorial.daily_limit == 100 and .editorial.api_daily_limit == 100' \
        "$reports/after-rollout.json" > /dev/null
    browser_acceptance e02-reuse-prepare --video "$video" --e02-provider-evidence "$provider"
    draft_id="$(jq -er --arg commit "$GITHUB_SHA" --arg original "$source_sha" '
        select(.commit == $commit and .status == "passed" and .phase == "e02-reuse-prepare")
        | .reused_source | select(.fixture_sha256 == $original and .revision == 2)
        | .id | select(test("^[a-f0-9]{32}$"))
    ' "$prep")"
    encoded_texts="$(jq -er '[.cues[].text] | tojson | @base64 | gsub("[+]"; "-") | gsub("/"; "_")' "$provider")"
    [[ "$encoded_texts" =~ ^[A-Za-z0-9_-]{20,512}={0,2}$ ]]
    run jobs execute clipforge-int-worker --wait --tasks=1 \
        --args="-m,app.cloud.translation_fixture,$owner,$job,$source_sha,--replay,$draft_id,2,$encoded_texts"
    browser_acceptance e02 --video "$video" --e02-provider-evidence "$provider"
}

pause_and_audio_acceptance() {
    local increment="$1" receipt="$2"
    local previous="$reports/previous-live.json" state="$DELIVERY_DIR/browser-private.json"
    local audio="$DELIVERY_DIR/chapter.mp3" video="$DELIVERY_DIR/pauses.mp4" owner job source_sha pid row
    local reference=https://archive.org/download/donquijote_2507_librivox/donquijote_008_cervantes_64kb.mp3
    local digest=8fa9d75f7a16b8be5f4b5c60f0b73438fd7abfe0408a12d4b3090f982eff1587
    local -a seeds pids=()
    verify_focused_baseline "$increment" "$receipt"
    download_natural_fixture "$audio" "$reference" "$digest"
    python -m app.pause_fixture "$audio" "$video"
    source_sha="$(sha256sum "$video" | cut -d ' ' -f 1)"
    [[ "$source_sha" =~ ^[a-f0-9]{64}$ ]]
    jq -n --arg source "$reference" --arg audio_sha "$digest" --arg video_sha "$source_sha" \
        '{source_url:$source,audio_sha256:$audio_sha,video_sha256:$video_sha,duration_seconds:1200,
          clip:[1100,1124],type:"natural_speech_with_authored_test_intervals",reader:"Lu",
          catalog:"LibriVox · Don Quijote, capítulo VIII",license:"Public Domain Mark 1.0"}' > "$reports/$increment-source.json"
    browser_on_rollout "$previous" "$increment-prepare" --video "$video"
    jq -e '.accounts | length == 3 and all(.[]; (.owner_id|test("^[a-f0-9]{32}$")) and (.job_id|test("^[a-f0-9]{32}$")))
        and ((map(.owner_id)|unique|length) == 3) and ((map(.job_id)|unique|length) == 3)' "$state" >/dev/null
    mapfile -t seeds < <(jq -r '.accounts[]|[.owner_id,.job_id]|@tsv' "$state")
    : > "$DELIVERY_DIR/focused-promoting"
    run jobs update clipforge-int-worker --image "$TF_VAR_worker_image" \
        --update-env-vars "CLIPFORGE_REVISION=$GITHUB_SHA"
    for row in "${seeds[@]}"; do
        IFS=$'\t' read -r owner job <<< "$row"
        run jobs execute clipforge-int-worker --wait --tasks=1 \
            --args="-m,app.cloud.pause_fixture,$owner,$job,$source_sha" &
        pids+=("$!")
    done
    local seed_failed=0
    for pid in "${pids[@]}"; do
        wait "$pid" || seed_failed=1
    done
    [[ "$seed_failed" == 0 ]]
    apply_beta true "run-$GITHUB_RUN_ID-a$GITHUB_RUN_ATTEMPT" replacement
    capture_rollout after
    jq -e '.worker_configuration.cpu == "4" and .worker_configuration.memory == "4Gi" and
        .editorial.daily_limit == 100 and .editorial.api_daily_limit == 100' "$reports/after-rollout.json" >/dev/null
    capture_migrator_profile "$reports/$increment-active-migrator.json" "$reports/after-rollout.json"
    if [[ "$increment" == e04 ]]; then
        compare_worker_reuse "$video"
    fi
    browser_acceptance "$increment" --video "$video"
    if [[ "$increment" == e04 ]]; then
        capture_worker_comparison
    fi
}

worker_reuse_seconds() {
    run jobs describe clipforge-int-worker --format='json(spec.template.spec.template.spec.containers)' |
        jq -er '[.spec.template.spec.template.spec.containers[0].env[]?
                 | select(.name == "CLIPFORGE_INT_WORKER_REUSE_SECONDS")][0].value // "0"'
}

set_worker_reuse() {
    local wanted="$1" active
    active="$(worker_reuse_seconds)" || return
    if [[ "$active" == "$wanted" ]]; then
        return
    fi
    case "$wanted" in
        0) run jobs update clipforge-int-worker --remove-env-vars CLIPFORGE_INT_WORKER_REUSE_SECONDS || return ;;
        12) run jobs update clipforge-int-worker --update-env-vars CLIPFORGE_INT_WORKER_REUSE_SECONDS=12 || return ;;
        *) return 2 ;;
    esac
    [[ "$(worker_reuse_seconds)" == "$wanted" ]]
}

c05_formats_acceptance() {
    local previous="$reports/previous-live.json" state="$DELIVERY_DIR/browser-private.json"
    local audio="$DELIVERY_DIR/chapter.mp3" video="$DELIVERY_DIR/pauses.mp4" vertical="$DELIVERY_DIR/vertical/pauses.mp4"
    local reference=https://archive.org/download/donquijote_2507_librivox/donquijote_008_cervantes_64kb.mp3
    local digest=8fa9d75f7a16b8be5f4b5c60f0b73438fd7abfe0408a12d4b3090f982eff1587
    local horizontal_sha vertical_sha owner job source_sha pid row seed_failed=0
    local -a seeds pids=()
    verify_focused_baseline c05-formats "$INT_C05_FORMATS_ACCEPTANCE"
    jq -e '.worker_trial.status == "passed" and .worker_trial.comparison.warm_window_effect_verified
           and .worker_trial.comparison.expiry.verified' "$INT_C05_FORMATS_ACCEPTANCE" >/dev/null
    browser_on_rollout "$previous" c05-formats-recover-cleanup \
        --c05-cleanup-evidence "$DELIVERY_DIR/c05-formats-trial/browser-c05-formats-prepare.json"
    cp config/int-c05-worker-audit.json "$reports/c05-reuse-reconciled.json"
    download_natural_fixture "$audio" "$reference" "$digest"
    python -m app.pause_fixture "$audio" "$video"
    mkdir "$DELIVERY_DIR/vertical"
    ffmpeg -hide_banner -loglevel error -nostdin -i "$video" -vf 'transpose=clock' -c:v libx264 \
        -preset ultrafast -threads 2 -crf 29 -pix_fmt yuv420p -c:a copy -map_metadata -1 "$vertical"
    horizontal_sha="$(sha256sum "$video" | cut -d ' ' -f 1)"
    vertical_sha="$(sha256sum "$vertical" | cut -d ' ' -f 1)"
    browser_on_rollout "$previous" c05-formats-prepare --video "$video" --c05-vertical-video "$vertical"
    local prepared="$reports/browser-c05-formats-prepare.json"
    jq -e --arg h "$horizontal_sha" --arg v "$vertical_sha" --slurpfile state "$state" '
        .status == "passed" and ([.subjects[].source_sha256] == [$h,$v,$h])
        and ([.subjects[] | [.owner_id,.job_id]] == [$state[0].accounts[] | [.owner_id,.job_id]])
        and all(.subjects[]; (.owner_id|test("^[a-f0-9]{32}$")) and (.job_id|test("^[a-f0-9]{32}$")))
    ' "$prepared" >/dev/null
    mapfile -t seeds < <(jq -er '.subjects[]|[.owner_id,.job_id,.source_sha256]|@tsv' "$prepared")
    : > "$DELIVERY_DIR/focused-promoting"
    run jobs update clipforge-int-worker --image "$TF_VAR_worker_image" --update-env-vars "CLIPFORGE_REVISION=$GITHUB_SHA"
    for row in "${seeds[@]}"; do
        IFS=$'\t' read -r owner job source_sha <<< "$row"
        run jobs execute clipforge-int-worker --wait --tasks=1 --args="-m,app.cloud.pause_fixture,$owner,$job,$source_sha" &
        pids+=("$!")
    done
    for pid in "${pids[@]}"; do
        wait "$pid" || seed_failed=1
    done
    [[ "$seed_failed" == 0 ]]
    apply_beta true "run-$GITHUB_RUN_ID-a$GITHUB_RUN_ATTEMPT" replacement
    capture_rollout after
    capture_migrator_profile "$reports/c05-formats-active-migrator.json" "$reports/after-rollout.json"
    [[ "$(worker_reuse_seconds)" == 0 ]]
    # The immutable trial was completed against the same application and infrastructure sources.
    # The existing recovery pins restore 0 s if the protected browser acceptance fails.
    set_worker_reuse 12
    browser_acceptance c05-formats --video "$video" --c05-vertical-video "$vertical"
    jq -e --arg commit "$GITHUB_SHA" '
        .commit == $commit and .status == "passed" and
        any(.checks[]; .name == "c05_three_owned_creators_render_real_formats_and_preserve_e01_e02_e03_e04" and .status == "passed")
    ' "$reports/browser-c05-formats.json" >/dev/null
    [[ "$(worker_reuse_seconds)" == 12 ]]
    capture_rollout after
    jq --argjson reuse "$(worker_reuse_seconds)" '.worker_configuration += {reuse_seconds:$reuse}' \
        "$reports/after-rollout.json" > "$reports/c05-formats-active-worker.json"
}

capture_progressive_workers() {
    run jobs executions list --job clipforge-int-worker --limit 30 \
        --format='json(metadata.name,metadata.creationTimestamp,status.startTime,status.completionTime,status.runningCount,status.taskCount)' \
        > "$1"
}

f01_acceptance() {
    verify_focused_baseline f01 "$INT_F01_ACCEPTANCE"
    python -m scripts.int_hito_f01_fixture --directory "$DELIVERY_DIR"
    gcloud auth print-access-token --quiet |
        python -m scripts.int_progressive_network --report "$reports/f01-network-before-promotion.json"
    : > "$DELIVERY_DIR/focused-promoting"
    apply_beta true "run-$GITHUB_RUN_ID-a$GITHUB_RUN_ATTEMPT" replacement
    capture_rollout after
    capture_migrator_profile "$reports/f01-active-migrator.json" "$reports/after-rollout.json"
    [[ "$(worker_reuse_seconds)" == 12 ]]
    browser_acceptance f01 --video "$DELIVERY_DIR/follow.mp4"
    jq -e --arg commit "$GITHUB_SHA" '.commit == $commit and .status == "passed"' "$reports/browser-f01.json" >/dev/null
    jq -e '.worker_configuration.cpu == "4" and .worker_configuration.memory == "4Gi"
        and .worker_configuration.task_count == 1 and .worker_configuration.timeout_seconds == 1200
        and .worker_configuration.max_retries == 0 and .editorial.daily_limit == 100' "$reports/after-rollout.json" >/dev/null
    jq '.worker_configuration += {reuse_seconds:12}' "$reports/after-rollout.json" > "$reports/f01-active-worker.json"
}

progressive_case() {
    local rollout="$1" phase="$2" mode="$3" video="$4" preparation="$5"
    local ready="$DELIVERY_DIR/$2-ready.json" owner job sha md5 bytes expected source observer
    jq -e '.status == "passed" and (.subject |
        (.owner_id | test("^[a-f0-9]{32}$")) and (.job_id | test("^[a-f0-9]{32}$")) and
        (.source_sha256 | test("^[a-f0-9]{64}$")) and (.source_md5 | test("^[a-f0-9]{32}$")) and
        (.source_bytes | type == "number" and . > 0 and . <= 67108864 and . == floor))' "$preparation" >/dev/null
    IFS=$'\t' read -r owner job sha md5 bytes < <(jq -er \
        '.subject | [.owner_id,.job_id,.source_sha256,.source_md5,.source_bytes] | @tsv' "$preparation")
    [[ "$(sha256sum "$video" | cut -d ' ' -f 1)" == "$sha" && "$(stat -c %s "$video")" == "$bytes" ]]
    expected="$(jq -er '.commit | select(test("^[a-f0-9]{40}$"))' "$rollout")"
    source="$(cat scripts/int_hito_progressive_fixture.py)"
    [[ -n "$source" && "$source" != *~* && ! -e "$ready" ]]

    browser_on_rollout "$rollout" "$phase" --video "$video" &
    observer=$!
    local deadline=$((SECONDS + 90))
    while [[ ! -f "$ready" ]] && kill -0 "$observer" 2>/dev/null && (( SECONDS < deadline )); do
        sleep 1
    done
    if ! jq -e --arg owner "$owner" --arg job "$job" '. == {job_id:$job,owner_id:$owner}' "$ready" >/dev/null; then
        kill "$observer" 2>/dev/null || true
        wait "$observer" || true
        return 1
    fi
    capture_progressive_workers "$reports/progressive-work-before-$mode.json"
    if ! run jobs execute clipforge-int-worker --wait --tasks=1 \
        --args="^~^-c~$source~$mode~$owner~$job~$sha~$md5~$bytes~$expected" \
        --format='json(metadata.name,status.completionTime,status.succeededCount)' > "$reports/progressive-execution-$mode.json"; then
        kill "$observer" 2>/dev/null || true
        wait "$observer" || true
        return 1
    fi
    : > "$DELIVERY_DIR/$phase-fixture-done"
    wait "$observer"
}

create_progressive_fixture() {
    local audio="$DELIVERY_DIR/chapter.mp3" video="$1"
    local reference=https://archive.org/download/donquijote_2507_librivox/donquijote_008_cervantes_64kb.mp3
    local digest=8fa9d75f7a16b8be5f4b5c60f0b73438fd7abfe0408a12d4b3090f982eff1587
    download_natural_fixture "$audio" "$reference" "$digest"
    ffmpeg -hide_banner -loglevel error -nostdin -f lavfi -i 'testsrc2=size=960x540:rate=24' \
        -ss 1000 -i "$audio" -t 165 -map 0:v:0 -map 1:a:0 -map_metadata -1 \
        -c:v libx264 -preset veryfast -threads 2 -crf 27 -pix_fmt yuv420p -c:a aac -b:a 80k \
        -movflags +faststart "$video"
}

create_mov_fixture() {
    local video="$1" audio="$DELIVERY_DIR/chapter.mp3"
    download_natural_fixture "$audio" https://archive.org/download/donquijote_2507_librivox/donquijote_008_cervantes_64kb.mp3 \
        8fa9d75f7a16b8be5f4b5c60f0b73438fd7abfe0408a12d4b3090f982eff1587
    ffmpeg -hide_banner -loglevel error -nostdin -f lavfi -i 'testsrc2=size=640x360:rate=24' \
        -ss 1000 -i "$audio" -t 55 -map 0:v:0 -map 1:a:0 -map_metadata -1 \
        -c:v libx264 -preset veryfast -threads 2 -crf 27 -pix_fmt yuv420p -c:a aac -b:a 80k \
        -movflags +faststart "$video"
    ffmpeg -hide_banner -loglevel error -nostdin -i "$video" -map 0:v:0 -map 0:a:0 \
        -c copy -movflags +faststart -f mov "${video%.mp4}.MOV"
}

workspace_acceptance() {
    local mode="$1" baseline="$2"
    local video="$DELIVERY_DIR/progressive.mp4" rollout="$reports/after-rollout.json"
    verify_focused_baseline "$mode" "$baseline"
    if [[ "$mode" == mov ]]; then
        video="$DELIVERY_DIR/mov-control.mp4"
        create_mov_fixture "$video"
    else
        create_progressive_fixture "$video"
    fi
    gcloud auth print-access-token --quiet |
        python -m scripts.int_progressive_network --report "$reports/$mode-network-before-promotion.json"
    : > "$DELIVERY_DIR/focused-promoting"
    apply_beta true "run-$GITHUB_RUN_ID-a$GITHUB_RUN_ATTEMPT" replacement
    capture_rollout after
    capture_migrator_profile "$reports/$mode-active-migrator.json" "$rollout"
    [[ "$(worker_reuse_seconds)" == 12 ]]
    jq -e --slurpfile base "$baseline" '
        (.worker_configuration | del(.generation)) == ($base[0].worker_configuration | del(.generation,.reuse_seconds))
        and .editorial == $base[0].baseline.editorial' "$rollout" >/dev/null
    jq '.worker_configuration += {reuse_seconds:12}' "$rollout" > "$reports/$mode-active-worker.json"
    if [[ "$mode" == mov ]]; then
        browser_acceptance "$mode" --video "$video"
        jq -e --arg commit "$GITHUB_SHA" '.commit == $commit and .status == "passed"' "$reports/browser-mov.json" >/dev/null
        return
    fi
    browser_acceptance "$mode-prepare" --video "$video"
    progressive_case "$rollout" "$mode" progressive "$video" "$reports/browser-$mode-prepare.json"
    local phase
    local -a phases=("$mode-prepare" "$mode")
    if [[ "$mode" == ux02 ]]; then
        browser_acceptance progressive-prepare-fault --video "$video"
        progressive_case "$rollout" progressive-fault fault "$video" "$reports/browser-progressive-prepare-fault.json"
        browser_acceptance ux02-delete --video "$video"
        phases+=(progressive-fault ux02-delete)
    fi
    for phase in "${phases[@]}"; do
        jq -e --arg commit "$GITHUB_SHA" '.commit == $commit and .status == "passed"' "$reports/browser-$phase.json" >/dev/null
    done
}

progressive_acceptance() {
    local previous="$reports/previous-live.json" video="$DELIVERY_DIR/progressive.mp4"
    verify_focused_baseline progressive "$INT_PROGRESSIVE_ACCEPTANCE"
    [[ "$(worker_reuse_seconds)" == 12 ]]
    create_progressive_fixture "$video"
    browser_on_rollout "$previous" progressive-prepare-batch --video "$video"
    progressive_case "$previous" progressive-baseline batch "$video" "$reports/browser-progressive-prepare-batch.json"
    gcloud auth print-access-token --quiet |
        python -m scripts.int_progressive_network --report "$reports/progressive-network-before-promotion.json"
    : > "$DELIVERY_DIR/focused-promoting"
    apply_beta true "run-$GITHUB_RUN_ID-a$GITHUB_RUN_ATTEMPT" replacement
    capture_rollout after
    capture_migrator_profile "$reports/progressive-active-migrator.json" "$reports/after-rollout.json"
    [[ "$(worker_reuse_seconds)" == 12 ]]
    local active="$reports/after-rollout.json"
    browser_acceptance progressive-prepare --video "$video"
    progressive_case "$active" progressive progressive "$video" "$reports/browser-progressive-prepare.json"
    jq -e --arg commit "$GITHUB_SHA" '.commit == $commit and .status == "passed"' \
        "$reports/browser-progressive.json" >/dev/null
    browser_acceptance progressive-prepare-fault --video "$video"
    progressive_case "$active" progressive-fault fault "$video" "$reports/browser-progressive-prepare-fault.json"
    jq -e --arg commit "$GITHUB_SHA" '.commit == $commit and .status == "passed"' \
        "$reports/browser-progressive-fault.json" >/dev/null
    jq -e '.worker_configuration.cpu == "4" and .worker_configuration.memory == "4Gi" and
           .worker_configuration.task_count == 1 and .worker_configuration.timeout_seconds == 1200 and
           .editorial.daily_limit == 100 and .editorial.api_daily_limit == 100' "$reports/after-rollout.json" >/dev/null
    [[ "$(worker_reuse_seconds)" == 12 ]]
    jq '.worker_configuration += {reuse_seconds:12}' "$reports/after-rollout.json" > "$reports/progressive-active-worker.json"
}

compare_worker_reuse() {
    local video="$1"
    [[ "$(worker_reuse_seconds)" == 0 ]]
    if browser_acceptance e04-worker-cold --video "$video"; then
        run jobs update clipforge-int-worker --update-env-vars CLIPFORGE_INT_WORKER_REUSE_SECONDS=12
        [[ "$(worker_reuse_seconds)" == 12 ]]
        if ! browser_acceptance e04-worker-reuse --video "$video"; then
            printf '%s\n' 'The scoped reuse browser comparison did not pass.' >&2
        fi
        run jobs update clipforge-int-worker --remove-env-vars CLIPFORGE_INT_WORKER_REUSE_SECONDS
        [[ "$(worker_reuse_seconds)" == 0 ]]
    fi
    capture_rollout after
    jq --argjson reuse "$(worker_reuse_seconds)" '.worker_configuration += {reuse_seconds:$reuse}' \
        "$reports/after-rollout.json" > "$reports/e04-active-worker.json"
}

capture_worker_comparison() {
    local access
    access="$(timeout 20s gcloud auth print-access-token --quiet 2>"$DELIVERY_DIR/e04-worker-metadata-auth.err")" || access=""
    printf '%s\n' "$access" | python -m scripts.int_hito_e04_worker collect --access-token-stdin --commit "$GITHUB_SHA" \
        --cold "$reports/browser-e04-worker-cold.json" --reuse "$reports/browser-e04-worker-reuse.json" \
        --report "$reports/e04-worker-comparison.json"
}

capture_migrator_profile() {
    local destination="$1" pin="$2"
    run jobs describe "$migrator" --format='json(metadata.generation,status.observedGeneration,spec.template.spec)' |
        jq -e --slurpfile runtime "$pin" '
            .spec.template.spec as $job | $job.template.spec as $task | $task.containers[0] as $container |
            select((.metadata.generation | tonumber) == (.status.observedGeneration | tonumber)
                and $container.image == $runtime[0].migrator_image
                and $container.command == ["python"] and $container.args == ["-m","app.cloud.migrate_beta"]
                and $container.resources.limits == {cpu:"1",memory:"512Mi"}
                and (($task.timeoutSeconds | tonumber) == 600) and (($task.maxRetries // 0) | tonumber) == 0) |
            {generation:(.metadata.generation|tonumber), image:$container.image, command:$container.command,
             args:$container.args, task_count:(($job.taskCount // 1) | tonumber),
             parallelism:(($job.parallelism // 1) | tonumber),
             timeout_seconds:($task.timeoutSeconds | tonumber), max_retries:(($task.maxRetries // 0) | tonumber),
             cpu:$container.resources.limits.cpu, memory:$container.resources.limits.memory,
             service_account:$task.serviceAccountName}
        ' > "$destination"
}

capture_prior_worker() {
    run jobs describe clipforge-int-worker --format='json(metadata.generation,status.observedGeneration,spec.template.spec)' |
        jq -e --slurpfile prior "$reports/previous-live.json" '
            .spec.template.spec.template.spec.containers[0] as $container |
            select((.metadata.generation | tonumber) == (.status.observedGeneration | tonumber) and
               $container.image == $prior[0].worker_image and
               $container.resources.limits.cpu == "4" and $container.resources.limits.memory == "4Gi") |
            {generation: (.metadata.generation | tonumber),
             observed_generation: (.status.observedGeneration | tonumber), image:$container.image,
             cpu:$container.resources.limits.cpu,memory:$container.resources.limits.memory,
             task_count:(.spec.template.spec.taskCount // 1),
             parallelism:(.spec.template.spec.parallelism // 1),
             timeout_seconds: (.spec.template.spec.template.spec.timeoutSeconds | tonumber),
             max_retries: .spec.template.spec.template.spec.maxRetries,
             editorial: $prior[0].editorial}' > "$1"
}

caption_color_cleanup() {
    local phase="${1:-caption-color-cleanup}" state="$DELIVERY_DIR/browser-private.json" revision receipt
    if [[ ! -f "$state" ]]; then
        return 0
    fi
    revision="$(curl --silent --fail --max-time 15 "$public/environment" | jq -er '.revision')"
    receipt="$reports/previous-live.json"
    if [[ "$revision" == "$GITHUB_SHA" ]]; then
        receipt="$reports/after-rollout.json"
    fi
    [[ "$(jq -er '.commit' "$receipt")" == "$revision" ]]
    browser_on_rollout "$receipt" "$phase"
}

verify_focused_baseline() {
    local increment="$1" receipt="$2"
    case "$increment" in
        c04|c05|c05-formats|c06|logos|caption-color|mixed-zip|d01|d02|d03|e01|e02|e03|e04|progressive|f01|ux02|ux03|ux04|mov) ;;
        *) return 1 ;;
    esac
    [[ "$receipt" == "$reports/$increment-baseline.json" && -f "$receipt" && ! -L "$receipt" ]]
    jq -e --arg schema "clipforge-int-$increment-baseline-1" --arg increment "$increment" --arg commit "$GITHUB_SHA" \
        --slurpfile previous "$reports/previous-live.json" '
        .schema == $schema and .status == "passed" and .target_commit == $commit and
        (.baseline as $expected | $previous[0] as $live |
        ($expected | {
            commit, frontend_revision, api_revision, worker_image, migrator_image,
            editorial: (.editorial | del(.api_daily_limit))
        }) == ($live | {commit,frontend_revision,api_revision,worker_image,migrator_image,editorial}) and
        (($increment != "logos" and $increment != "caption-color" and $increment != "mixed-zip" and $increment != "d01" and $increment != "d02" and $increment != "d03" and $increment != "e01" and $increment != "e02" and $increment != "e03" and $increment != "e04" and $increment != "c05-formats" and $increment != "progressive" and $increment != "f01" and $increment != "ux02" and $increment != "ux03" and $increment != "ux04" and $increment != "mov") or
           (($expected | {worker_source,worker_cpu,worker_memory}) == ($live | {worker_source,worker_cpu,worker_memory})
            and $live.migrator_source == $expected.commit)) and
         (($increment != "progressive" and $increment != "f01" and $increment != "ux02" and $increment != "ux03" and $increment != "ux04" and $increment != "mov") or $live.worker_reuse_seconds == $expected.worker_reuse_seconds))
    ' "$receipt" > /dev/null
}

restore_migrator_pin() {
    local image current
    image="$(jq -er '.migrator_image' "$reports/previous-live.json")" || return
    [[ "$image" =~ ^us-central1-docker\.pkg\.dev/clipforgebeta2/clipforge-int/beta-web@sha256:[a-f0-9]{64}$ ]] || return
    current="$(run jobs describe "$migrator" --format='value(spec.template.spec.template.spec.containers[0].image)')" || return
    if [[ "$image" != "$current" ]]; then
        run jobs update "$migrator" --image "$image"
    fi
}

run_migration() {
    CLOUDSDK_AUTH_ACCESS_TOKEN="$CLIPFORGE_GCP_DEPLOY_TOKEN" run jobs execute "$migrator" --wait
}

restore_failed_delivery() {
    local keep_public=false
    if [[ -f "$DELIVERY_DIR/focused-promoting" ]]; then
        keep_public=true
    fi
    if [[ -f "$reports/previous-live.json" ]] && restore_previous "$keep_public"; then
        printf '%s\n' 'The last healthy public beta revisions, worker and migrator pin were restored.' > "$reports/acceptance-failure.txt"
    elif [[ "$keep_public" == true ]]; then
        printf '%s\n' 'Automatic restoration was incomplete. Public access remains enabled.' > "$reports/acceptance-failure.txt"
        return 1
    elif apply_beta false "run-$GITHUB_RUN_ID-b$GITHUB_RUN_ATTEMPT" hidden; then
        printf '%s\n' 'Public access disabled after unsuccessful Hito B acceptance.' > "$reports/acceptance-failure.txt"
    else
        printf '%s\n' 'Hito B acceptance failed and disabling public access also failed.' > "$reports/acceptance-failure.txt"
        return 1
    fi
}

rollback_delivery() {
    local result="$?"
    if [[ "$result" -ne 0 ]]; then
        restore_failed_delivery
    fi
}

if [[ -n "${INT_WORKER_BENCHMARK_BASE:-}" ]]; then
    case "${1:-}" in
        publish|benchmark-prepare|benchmark-setup|benchmark-run|benchmark-restore|benchmark-cleanup) ;;
        *) exit 2 ;;
    esac
fi

case "${1:-}" in
    publish)
        publish_beta
        ;;
    prepare)
        if [[ -e config/int-worker-profile.json ]]; then
            expected_cpu="$(jq -er '.worker_cpu | select(. == 2 or . == 4)' config/int-worker-profile.json)"
            active_cpu="$(run jobs describe clipforge-int-worker --format='value(spec.template.spec.template.spec.containers[0].resources.limits.cpu)')"
            if [[ "$active_cpu" != "$expected_cpu" ]]; then
                printf '%s\n' 'The worker profile must be adopted before a regular INT rollout.' >&2
                exit 1
            fi
        fi
        tf init -input=false -lockfile=readonly -no-color \
            -backend-config=bucket=clipforgebeta2-tfstate-int -backend-config=prefix=terraform/int-beta
        tf validate -no-color
        capture_previous
        if [[ -n "${INT_C04_ACCEPTANCE:-}${INT_CREATOR_LOGOS_ACCEPTANCE:-}${INT_D02_ACCEPTANCE:-}${INT_D03_ACCEPTANCE:-}${INT_E01_ACCEPTANCE:-}${INT_E02_ACCEPTANCE:-}${INT_E03_ACCEPTANCE:-}${INT_E04_ACCEPTANCE:-}${INT_C05_FORMATS_ACCEPTANCE:-}${INT_PROGRESSIVE_ACCEPTANCE:-}${INT_F01_ACCEPTANCE:-}${INT_UX02_ACCEPTANCE:-}${INT_UX03_ACCEPTANCE:-}${INT_UX04_ACCEPTANCE:-}${INT_MOV_ACCEPTANCE:-}" ]]; then
            if [[ -n "${INT_F01_ACCEPTANCE:-}${INT_UX02_ACCEPTANCE:-}${INT_UX03_ACCEPTANCE:-}${INT_UX04_ACCEPTANCE:-}${INT_MOV_ACCEPTANCE:-}" ]]; then
                key=f01
                baseline="${INT_F01_ACCEPTANCE:-}"
                if [[ -n "${INT_MOV_ACCEPTANCE:-}" ]]; then
                    key=mov
                    baseline="$INT_MOV_ACCEPTANCE"
                elif [[ -n "${INT_UX04_ACCEPTANCE:-}" ]]; then
                    key=ux04
                    baseline="$INT_UX04_ACCEPTANCE"
                elif [[ -n "${INT_UX03_ACCEPTANCE:-}" ]]; then
                    key=ux03
                    baseline="$INT_UX03_ACCEPTANCE"
                elif [[ -n "${INT_UX02_ACCEPTANCE:-}" ]]; then
                    key=ux02
                    baseline="$INT_UX02_ACCEPTANCE"
                fi
                verify_focused_baseline "$key" "$baseline"
                [[ "$(worker_reuse_seconds)" == 12 ]]
                capture_prior_worker "$reports/$key-prior-worker.json"
                capture_migrator_profile "$reports/$key-prior-migrator.json" "$reports/previous-live.json"
                jq -e --slurpfile base "$baseline" '
                    .generation >= $base[0].worker_configuration.generation and
                    ({cpu,memory,task_count,parallelism,timeout_seconds,max_retries}
                    == ($base[0].worker_configuration | {cpu,memory,task_count,parallelism,timeout_seconds,max_retries}))
                ' "$reports/$key-prior-worker.json" >/dev/null
                jq -e --slurpfile base "$baseline" '
                    .generation >= $base[0].migrator_configuration.generation and
                    del(.generation) == ($base[0].migrator_configuration | del(.generation))
                ' "$reports/$key-prior-migrator.json" >/dev/null
            elif [[ -n "${INT_PROGRESSIVE_ACCEPTANCE:-}" ]]; then
                verify_focused_baseline progressive "$INT_PROGRESSIVE_ACCEPTANCE"
                [[ "$(worker_reuse_seconds)" == 12 ]]
                capture_prior_worker "$reports/progressive-prior-worker.json"
                capture_migrator_profile "$reports/progressive-prior-migrator.json" "$reports/previous-live.json"
                jq -e --slurpfile base "$INT_PROGRESSIVE_ACCEPTANCE" '
                    .generation >= $base[0].worker_configuration.generation and
                    ({cpu,memory,task_count,parallelism,timeout_seconds,max_retries}
                    == ($base[0].worker_configuration | {cpu,memory,task_count,parallelism,timeout_seconds,max_retries}))
                ' "$reports/progressive-prior-worker.json" >/dev/null
                jq -e --slurpfile base "$INT_PROGRESSIVE_ACCEPTANCE" '
                    .generation >= $base[0].migrator_configuration.generation and
                    (del(.generation) == ($base[0].migrator_configuration | del(.generation)))
                ' "$reports/progressive-prior-migrator.json" >/dev/null
            elif [[ -n "${INT_C05_FORMATS_ACCEPTANCE:-}" ]]; then
                verify_focused_baseline c05-formats "$INT_C05_FORMATS_ACCEPTANCE"
                [[ "$(worker_reuse_seconds)" == 0 ]]
                capture_prior_worker "$reports/c05-formats-prior-worker.json"
                capture_migrator_profile "$reports/c05-formats-prior-migrator.json" "$reports/previous-live.json"
                jq -e --slurpfile base "$INT_C05_FORMATS_ACCEPTANCE" '
                    ({cpu,memory,task_count,parallelism,timeout_seconds,max_retries}
                    == ($base[0].worker_configuration | {cpu,memory,task_count,parallelism,timeout_seconds,max_retries}))
                    and .generation >= $base[0].worker_configuration.generation
                ' "$reports/c05-formats-prior-worker.json" >/dev/null
                jq -e --slurpfile base "$INT_C05_FORMATS_ACCEPTANCE" '
                    (del(.generation) == ($base[0].migrator_configuration | del(.generation)))
                    and .generation >= $base[0].migrator_configuration.generation
                ' "$reports/c05-formats-prior-migrator.json" >/dev/null
            elif [[ -n "${INT_E04_ACCEPTANCE:-}" ]]; then
                verify_focused_baseline e04 "$INT_E04_ACCEPTANCE"
                [[ "$(worker_reuse_seconds)" == 0 ]]
                capture_prior_worker "$reports/e04-prior-worker.json"
                capture_migrator_profile "$reports/e04-prior-migrator.json" "$reports/previous-live.json"
                jq -e --slurpfile base "$INT_E04_ACCEPTANCE" '
                    (. | {cpu,memory,task_count,parallelism,timeout_seconds,max_retries})
                    == ($base[0].worker_configuration | {cpu,memory,task_count,parallelism,timeout_seconds,max_retries})
                    and .generation >= $base[0].worker_configuration.generation
                ' "$reports/e04-prior-worker.json" >/dev/null
                jq -e --slurpfile base "$INT_E04_ACCEPTANCE" '
                    (del(.generation) == ($base[0].migrator_configuration | del(.generation)))
                    and .generation >= $base[0].migrator_configuration.generation
                ' "$reports/e04-prior-migrator.json" >/dev/null
            elif [[ -n "${INT_E03_ACCEPTANCE:-}" ]]; then
                verify_focused_baseline e03 "$INT_E03_ACCEPTANCE"
                capture_prior_worker "$reports/e03-prior-worker.json"
                capture_migrator_profile "$reports/e03-prior-migrator.json" "$reports/previous-live.json"
                jq -e --slurpfile base "$INT_E03_ACCEPTANCE" '
                    (. | {cpu,memory,task_count,parallelism,timeout_seconds,max_retries})
                    == ($base[0].worker_configuration | {cpu,memory,task_count,parallelism,timeout_seconds,max_retries})
                    and .generation >= $base[0].worker_configuration.generation
                ' "$reports/e03-prior-worker.json" >/dev/null
            elif [[ -n "${INT_E02_ACCEPTANCE:-}" ]]; then
                verify_focused_baseline e02 "$INT_E02_ACCEPTANCE"
                capture_prior_worker "$reports/e02-prior-worker.json"
            elif [[ -n "${INT_E01_ACCEPTANCE:-}" ]]; then
                verify_focused_baseline e01 "$INT_E01_ACCEPTANCE"
                capture_prior_worker "$reports/e01-prior-worker.json"
            elif [[ -n "${INT_D03_ACCEPTANCE:-}" ]]; then
                verify_focused_baseline d03 "$INT_D03_ACCEPTANCE"
                capture_prior_worker "$reports/d03-prior-worker.json"
            elif [[ -n "${INT_D02_ACCEPTANCE:-}" ]]; then
                verify_focused_baseline d02 "$INT_D02_ACCEPTANCE"
                capture_prior_worker "$reports/d02-prior-worker.json"
            elif [[ -n "${INT_CREATOR_LOGOS_ACCEPTANCE:-}" ]]; then
                verify_focused_baseline logos "$INT_CREATOR_LOGOS_ACCEPTANCE"
            else
                verify_focused_baseline c04 "$INT_C04_ACCEPTANCE"
            fi
            # The additive migration can run while the accepted API and public frontend still serve traffic.
            if ! run jobs update "$migrator" --image "$TF_VAR_web_image"; then
                restore_migrator_pin
                exit 1
            fi
        elif [[ -n "${INT_C05_ACCEPTANCE:-}" ]]; then
            verify_focused_baseline c05 "$INT_C05_ACCEPTANCE"
        elif [[ -n "${INT_C06_ACCEPTANCE:-}" ]]; then
            verify_focused_baseline c06 "$INT_C06_ACCEPTANCE"
        elif [[ -n "${INT_CAPTION_COLOR_ACCEPTANCE:-}" ]]; then
            verify_focused_baseline caption-color "$INT_CAPTION_COLOR_ACCEPTANCE"
        elif [[ -n "${INT_MIXED_ZIP_ACCEPTANCE:-}" ]]; then
            verify_focused_baseline mixed-zip "$INT_MIXED_ZIP_ACCEPTANCE"
        elif [[ -n "${INT_D01_ACCEPTANCE:-}" ]]; then
            verify_focused_baseline d01 "$INT_D01_ACCEPTANCE"
            capture_prior_worker "$reports/d01-prior-worker.json"
        else
            trap rollback_delivery EXIT
            apply_beta false "run-$GITHUB_RUN_ID-b$GITHUB_RUN_ATTEMPT" private
            trap - EXIT
        fi
        ;;
    migrate)
        if [[ -n "${INT_C04_ACCEPTANCE:-}${INT_CREATOR_LOGOS_ACCEPTANCE:-}${INT_D02_ACCEPTANCE:-}${INT_D03_ACCEPTANCE:-}${INT_E01_ACCEPTANCE:-}${INT_E02_ACCEPTANCE:-}${INT_E03_ACCEPTANCE:-}${INT_E04_ACCEPTANCE:-}${INT_C05_FORMATS_ACCEPTANCE:-}${INT_PROGRESSIVE_ACCEPTANCE:-}${INT_F01_ACCEPTANCE:-}${INT_UX02_ACCEPTANCE:-}${INT_UX03_ACCEPTANCE:-}${INT_UX04_ACCEPTANCE:-}${INT_MOV_ACCEPTANCE:-}" ]]; then
            if ! run_migration; then
                restore_migrator_pin
                exit 1
            fi
        else
            trap rollback_delivery EXIT
            run_migration
            trap - EXIT
        fi
        ;;
    acceptance-open)
        if [[ -n "${INT_C04_ACCEPTANCE:-}" ]]; then
            verify_focused_baseline c04 "$INT_C04_ACCEPTANCE"
            create_fixture
            : > "$DELIVERY_DIR/focused-promoting"
            apply_beta true "run-$GITHUB_RUN_ID-a$GITHUB_RUN_ATTEMPT" replacement
            capture_rollout after
            browser_acceptance styles --video "$DELIVERY_DIR/fixture.mp4"
        elif [[ -n "${INT_C05_ACCEPTANCE:-}" ]]; then
            verify_focused_baseline c05 "$INT_C05_ACCEPTANCE"
            create_framing_fixture
            : > "$DELIVERY_DIR/focused-promoting"
            apply_beta true "run-$GITHUB_RUN_ID-a$GITHUB_RUN_ATTEMPT" replacement
            capture_rollout after
            browser_acceptance framing --video "$DELIVERY_DIR/framing.mp4"
        elif [[ -n "${INT_C06_ACCEPTANCE:-}" ]]; then
            verify_focused_baseline c06 "$INT_C06_ACCEPTANCE"
            create_zip_fixture
            : > "$DELIVERY_DIR/focused-promoting"
            apply_beta true "run-$GITHUB_RUN_ID-a$GITHUB_RUN_ATTEMPT" replacement
            capture_rollout after
            browser_acceptance zip --video "$DELIVERY_DIR/archive.mp4"
        elif [[ -n "${INT_CREATOR_LOGOS_ACCEPTANCE:-}" ]]; then
            verify_focused_baseline logos "$INT_CREATOR_LOGOS_ACCEPTANCE"
            create_framing_fixture
            : > "$DELIVERY_DIR/focused-promoting"
            apply_beta true "run-$GITHUB_RUN_ID-a$GITHUB_RUN_ATTEMPT" replacement
            capture_rollout after
            browser_acceptance logos --video "$DELIVERY_DIR/framing.mp4"
        elif [[ -n "${INT_CAPTION_COLOR_ACCEPTANCE:-}" ]]; then
            caption_color_acceptance
        elif [[ -n "${INT_MIXED_ZIP_ACCEPTANCE:-}" ]]; then
            mixed_zip_acceptance
        elif [[ -n "${INT_D01_ACCEPTANCE:-}" ]]; then
            d01_acceptance
        elif [[ -n "${INT_D02_ACCEPTANCE:-}" ]]; then
            d02_acceptance
        elif [[ -n "${INT_D03_ACCEPTANCE:-}" ]]; then
            d03_acceptance
        elif [[ -n "${INT_E01_ACCEPTANCE:-}" ]]; then
            e01_acceptance
        elif [[ -n "${INT_E02_ACCEPTANCE:-}" ]]; then
            e02_acceptance
        elif [[ -n "${INT_E03_ACCEPTANCE:-}" ]]; then
            pause_and_audio_acceptance e03 "$INT_E03_ACCEPTANCE"
        elif [[ -n "${INT_E04_ACCEPTANCE:-}" ]]; then
            pause_and_audio_acceptance e04 "$INT_E04_ACCEPTANCE"
        elif [[ -n "${INT_C05_FORMATS_ACCEPTANCE:-}" ]]; then
            c05_formats_acceptance
        elif [[ -n "${INT_PROGRESSIVE_ACCEPTANCE:-}" ]]; then
            progressive_acceptance
        elif [[ -n "${INT_F01_ACCEPTANCE:-}" ]]; then
            f01_acceptance
        elif [[ -n "${INT_MOV_ACCEPTANCE:-}" ]]; then
            workspace_acceptance mov "$INT_MOV_ACCEPTANCE"
        elif [[ -n "${INT_UX04_ACCEPTANCE:-}" ]]; then
            workspace_acceptance ux04 "$INT_UX04_ACCEPTANCE"
        elif [[ -n "${INT_UX03_ACCEPTANCE:-}" ]]; then
            workspace_acceptance ux03 "$INT_UX03_ACCEPTANCE"
        elif [[ -n "${INT_UX02_ACCEPTANCE:-}" ]]; then
            workspace_acceptance ux02 "$INT_UX02_ACCEPTANCE"
        elif [[ -n "${INT_DELETION_REPLAY_REPORT:-}" ]]; then
            [[ "$INT_DELETION_REPLAY_REPORT" == "$reports/deletion-replay.json" && ! -L "$INT_DELETION_REPLAY_REPORT" ]]
            jq -e '.schema == "clipforge-int-hito-b-delete-evidence-1" and .status == "passed"
                and .commit == "18924d0cafddaaa30c986e52bb4cfc3776c06059"' \
                "$INT_DELETION_REPLAY_REPORT" > /dev/null
            apply_beta true "run-$GITHUB_RUN_ID-a$GITHUB_RUN_ATTEMPT" replacement
            capture_rollout after
            browser_acceptance deletion-recheck
        else
            create_fixture
            apply_beta true "run-$GITHUB_RUN_ID-b$GITHUB_RUN_ATTEMPT" public
            capture_rollout before
            browser_acceptance prepare --video "$DELIVERY_DIR/fixture.mp4"
        fi
        ;;
    acceptance-verify)
        apply_beta true "run-$GITHUB_RUN_ID-a$GITHUB_RUN_ATTEMPT" replacement
        capture_rollout after
        browser_acceptance verify
        ;;
    capacity-setup|capacity-load|capacity-cuts|capacity-editorial|capacity-cleanup)
        load_replacement_rollout
        capacity_acceptance "${1#capacity-}"
        ;;
    benchmark-prepare|benchmark-setup|benchmark-run|benchmark-restore|benchmark-cleanup)
        source scripts/int_hito_c_worker_benchmark.sh
        run_worker_benchmark "$@"
        ;;
    rollback)
        if [[ -n "${INT_E04_ACCEPTANCE:-}" && -f "$DELIVERY_DIR/focused-promoting" && "$(worker_reuse_seconds)" != 0 ]]; then
            run jobs update clipforge-int-worker --remove-env-vars CLIPFORGE_INT_WORKER_REUSE_SECONDS
        fi
        if [[ -n "${INT_C04_ACCEPTANCE:-}${INT_C05_ACCEPTANCE:-}${INT_C06_ACCEPTANCE:-}${INT_CREATOR_LOGOS_ACCEPTANCE:-}${INT_CAPTION_COLOR_ACCEPTANCE:-}${INT_MIXED_ZIP_ACCEPTANCE:-}${INT_D01_ACCEPTANCE:-}${INT_D02_ACCEPTANCE:-}${INT_D03_ACCEPTANCE:-}${INT_E01_ACCEPTANCE:-}${INT_E02_ACCEPTANCE:-}${INT_E03_ACCEPTANCE:-}${INT_E04_ACCEPTANCE:-}${INT_C05_FORMATS_ACCEPTANCE:-}${INT_PROGRESSIVE_ACCEPTANCE:-}${INT_F01_ACCEPTANCE:-}${INT_UX02_ACCEPTANCE:-}${INT_UX03_ACCEPTANCE:-}${INT_UX04_ACCEPTANCE:-}${INT_MOV_ACCEPTANCE:-}" && ! -f "$DELIVERY_DIR/focused-promoting" ]]; then
            restore_migrator_pin
        else
            restore_failed_delivery
        fi
        ;;
    caption-color-cleanup)
        [[ -n "${INT_CAPTION_COLOR_ACCEPTANCE:-}${INT_MIXED_ZIP_ACCEPTANCE:-}" ]]
        caption_color_cleanup
        ;;
    d01-cleanup)
        [[ -n "${INT_D01_ACCEPTANCE:-}" ]]
        caption_color_cleanup d01-cleanup
        ;;
    d02-cleanup)
        [[ -n "${INT_D02_ACCEPTANCE:-}" ]]
        caption_color_cleanup d02-cleanup
        ;;
    d03-cleanup)
        [[ -n "${INT_D03_ACCEPTANCE:-}" ]]
        caption_color_cleanup d03-cleanup
        ;;
    e01-cleanup)
        [[ -n "${INT_E01_ACCEPTANCE:-}" ]]
        caption_color_cleanup e01-cleanup
        ;;
    e02-cleanup)
        [[ -n "${INT_E02_ACCEPTANCE:-}" ]]
        caption_color_cleanup e02-cleanup
        ;;
    e03-cleanup)
        [[ -n "${INT_E03_ACCEPTANCE:-}" ]]
        caption_color_cleanup e03-cleanup
        ;;
    e04-cleanup)
        [[ -n "${INT_E04_ACCEPTANCE:-}" ]]
        caption_color_cleanup e04-cleanup
        ;;
    c05-formats-cleanup)
        [[ -n "${INT_C05_FORMATS_ACCEPTANCE:-}" ]]
        caption_color_cleanup c05-formats-cleanup
        ;;
    progressive-cleanup)
        [[ -n "${INT_PROGRESSIVE_ACCEPTANCE:-}" ]]
        if [[ -f "$DELIVERY_DIR/browser-private.json" ]]; then
            caption_color_cleanup progressive-cleanup
        fi
        ;;
    f01-cleanup)
        [[ -n "${INT_F01_ACCEPTANCE:-}" ]]
        if [[ -f "$DELIVERY_DIR/browser-private.json" ]]; then
            caption_color_cleanup f01-cleanup
        fi
        ;;
    ux02-cleanup)
        [[ -n "${INT_UX02_ACCEPTANCE:-}${INT_UX03_ACCEPTANCE:-}${INT_UX04_ACCEPTANCE:-}" ]]
        if [[ -f "$DELIVERY_DIR/browser-private.json" ]]; then
            caption_color_cleanup progressive-cleanup
        fi
        ;;
    mov-cleanup)
        [[ -n "${INT_MOV_ACCEPTANCE:-}" ]]
        caption_color_cleanup mov-cleanup
        ;;
    *)
        exit 2
        ;;
esac

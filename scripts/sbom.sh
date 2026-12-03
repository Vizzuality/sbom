#!/usr/bin/env bash
# VizzHub SBOM action. Collects the deployed images, scans them with Syft, adds the source and
# platform documents and uploads one SBOM per component. Every failure becomes a workflow
# warning: the caller's deploy must never fail because of this action.
#
# Usage: sbom.sh collect|scan|platform|upload|summary   (state lives in $SBOM_WORK)
# Bash 3.2 compatible (macOS runners): no associative arrays, mapfile or ${x,,}.
set -uo pipefail
export LC_ALL=C

COMPONENT_RE='^[a-z0-9][a-z0-9-]{0,63}$'
DIGEST_RE='^sha256:[0-9a-f]{64}$'
# Also keeps refs safe as CLI arguments and header values: no leading dash, no whitespace.
REF_RE='^[A-Za-z0-9][A-Za-z0-9._/:@-]*$'
MAX_REF_LENGTH=512   # VizzHub's limit; not in the regex: macOS caps {m,n} at 255
ENVIRONMENT_RE='^(production|staging)(-[a-z0-9][a-z0-9-]*)?$'
PROFILE_RE='^[A-Za-z0-9][A-Za-z0-9_.-]*$'
PLATFORM_RE='^[a-z0-9]+/[a-z0-9]+(/[a-z0-9]+)?$'
SEP=$'\x1f'

WORK="${SBOM_WORK:-}"
TARGETS="$WORK/targets.tsv"     # component, ref
UPLOADS="$WORK/uploads.tsv"     # kind, component, image, digest, file, count

# Workflow commands are line based: escape so a value can never start a command of its own.
escape() {
  local msg="$*"
  msg=${msg//\%/%25}
  msg=${msg//$'\r'/%0D}
  msg=${msg//$'\n'/%0A}
  printf '%s' "$msg"
}

warn() {
  echo "::warning title=SBOM::$(escape "$@")"
}

# Text from outside (server responses): indented so no line can start with "::".
print_indented() {
  printf '%s\n' "$1" | sed -e 's/^/    /'
}

skip() {
  warn "$@"
  echo x >> "$WORK/skipped"
}

trim() {
  local s=$1
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "$s"
}

sha256_file() {
  if command -v sha256sum >/dev/null; then
    sha256sum "$1" | awk '{ print $1 }'
  else
    shasum -a 256 "$1" | awk '{ print $1 }'
  fi
}

# A relative path that starts with a dash would be read as an option.
safe_path() {
  case "$1" in
    /*) printf '%s' "$1" ;;
    *) printf './%s' "$1" ;;
  esac
}

# Lowercase, anything outside [a-z0-9-] becomes "-", must start alphanumeric, at most 64.
sanitize_component() {
  local s
  s=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | sed -e 's/[^a-z0-9-]/-/g' -e 's/^-*//')
  s=${s:0:64}
  s=$(printf '%s' "$s" | sed -e 's/-*$//')
  [[ -n "$s" ]] || s=component
  printf '%s' "$s"
}

component_taken() {
  cut -f1 "$TARGETS" | grep -qxF -- "$1"
}

# derived=1: the name comes from a compose service or a container, so it is sanitized and a
# collision with a different image gets -2, -3... Explicit names are validated, never renamed.
add_target() {
  local comp=$1 ref=$2 derived=$3 base existing n suffix
  if [[ ! "$ref" =~ $REF_RE || ${#ref} -gt $MAX_REF_LENGTH ]]; then
    skip "invalid image reference for '${comp}'; skipped"
    return
  fi
  if [[ "$derived" == 1 ]]; then
    base=$(sanitize_component "$comp")
    existing=$(awk -F '\t' -v b="$base" -v r="$ref" '$1 == b && $2 == r { print $3; exit }' \
      "$WORK/derived.tsv")
    [[ -z "$existing" ]] || return 0
    comp=$base
    n=2
    while component_taken "$comp"; do
      suffix="-${n}"
      comp="${base:0:$((64 - ${#suffix}))}${suffix}"
      n=$((n + 1))
    done
    printf '%s\t%s\t%s\n' "$base" "$ref" "$comp" >> "$WORK/derived.tsv"
  elif [[ ! "$comp" =~ $COMPONENT_RE ]]; then
    skip "component '${comp}' must match ${COMPONENT_RE}; skipped"
    return
  elif grep -qxF -- "${comp}"$'\t'"${ref}" "$TARGETS"; then
    return
  elif component_taken "$comp"; then
    warn "component '${comp}' is given more than once with different images; each is uploaded"
  fi
  printf '%s\t%s\n' "$comp" "$ref" >> "$TARGETS"
}

collect_images() {
  local line
  while IFS= read -r line <&3; do
    line=$(trim "$line")
    [[ -z "$line" || "$line" == \#* ]] && continue
    if [[ "$line" != *=* ]]; then
      skip "'images' lines must be component=ref; skipped one"
      continue
    fi
    add_target "$(trim "${line%%=*}")" "$(trim "${line#*=}")" 0
  done 3<<< "${SBOM_IMAGES:-}"
}

collect_compose() {
  local file profiles=() p json service image
  file=$(safe_path "$SBOM_COMPOSE_FILE")
  if [[ ! -f "$file" ]]; then
    skip "compose file not found: ${SBOM_COMPOSE_FILE}"
    return
  fi
  set -f
  for p in $(printf '%s' "${SBOM_COMPOSE_PROFILES:-}" | tr ',' ' '); do
    if [[ "$p" =~ $PROFILE_RE ]]; then
      profiles+=(--profile "$p")
    else
      warn "ignoring invalid compose profile '${p}'"
    fi
  done
  set +f
  if ! json=$(docker compose --file "$file" ${profiles[@]+"${profiles[@]}"} config --format json \
    </dev/null); then
    skip "docker compose could not read ${SBOM_COMPOSE_FILE}"
    return
  fi
  while IFS="$SEP" read -r service image <&3; do
    if [[ -z "$image" ]]; then
      skip "compose service '${service}' has no image (build only); skipped"
      continue
    fi
    add_target "$service" "$image" 1
  done 3< <(jq -r '.services // {} | to_entries[] | "\(.key)\u001f\(.value.image // "")"' \
    <<< "$json")
}

collect_manifests() {
  local file json name image
  file=$(safe_path "$SBOM_MANIFESTS")
  if [[ ! -f "$file" ]]; then
    skip "manifests file not found: ${SBOM_MANIFESTS}"
    return
  fi
  if ! json=$(yq ea -o=json -I=0 '[.]' "$file" </dev/null); then
    skip "could not parse ${SBOM_MANIFESTS} as YAML"
    return
  fi
  while IFS="$SEP" read -r name image <&3; do
    if [[ -z "$image" ]]; then
      skip "container '${name}' has no image; skipped"
      continue
    fi
    add_target "${name:-container}" "$image" 1
  done 3< <(jq -r '
    .[] | select(type == "object")
    | if .kind == "List" then (.items // [])[] else . end
    | select(.kind | IN("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"))
    | if .kind == "CronJob" then .spec.jobTemplate.spec.template.spec else .spec.template.spec end
    | ((.initContainers // []) + (.containers // []))[]
    | "\(.name // "")\u001f\(.image // "")"' <<< "$json")
}

cmd_collect() {
  : > "$TARGETS"
  : > "$WORK/derived.tsv"
  if [[ -n "${SBOM_IMAGE:-}" ]]; then
    if [[ -z "${SBOM_COMPONENT:-}" ]]; then
      skip "'image' needs 'component'; skipped"
    else
      add_target "$SBOM_COMPONENT" "$SBOM_IMAGE" 0
    fi
  elif [[ -n "${SBOM_COMPONENT:-}" ]]; then
    warn "'component' is ignored without 'image'"
  fi
  collect_images
  [[ -z "${SBOM_COMPOSE_FILE:-}" ]] || collect_compose
  [[ -z "${SBOM_MANIFESTS:-}" ]] || collect_manifests
  echo "Images to scan: $(wc -l < "$TARGETS" | tr -d ' ')"
  awk -F '\t' '{ printf "  %s  %s\n", $1, $2 }' "$TARGETS"
}

# Name without tag or digest; a registry port (host:5000/x) is kept.
image_name() {
  local name last
  name="${1%%@*}"
  last="${name##*/}"
  if [[ "$last" == *:* ]]; then name="${name%:*}"; fi
  printf '%s' "$name"
}

# os/arch[/variant] scanned from a multi-arch image: the input, else the runner's own.
scan_platform() {
  local arch
  if [[ -n "${SBOM_IMAGE_PLATFORM:-}" ]]; then
    printf '%s' "$SBOM_IMAGE_PLATFORM"
    return 0
  fi
  case "${RUNNER_ARCH:-X64}" in
    ARM64) arch=arm64 ;;
    ARM) arch=arm ;;
    *) arch=amd64 ;;
  esac
  printf 'linux/%s' "$arch"
}

# Prints the digest to scan: the image's own, or for a multi-arch index the manifest of
# scan_platform (Syft would otherwise pick the runner's, whatever the servers run).
# The index digest, if any, goes to digests.tsv for the SBOM metadata.
resolve_digest() {
  local ref=$1 platform manifest digest index=""
  digest=$(awk -F '\t' -v r="$ref" '$1 == r { print $2; exit }' "$WORK/digests.tsv")
  if [[ -z "$digest" ]]; then
    platform=$(scan_platform)
    manifest=$(docker buildx imagetools inspect "$ref" --format '{{json .Manifest}}' </dev/null) \
      || return 1
    if jq -e '.manifests | type == "array"' <<< "$manifest" >/dev/null 2>&1; then
      index=$(jq -r '.digest // empty' <<< "$manifest")
      digest=$(jq -r --arg p "$platform" '
        ($p | split("/")) as [$os, $arch, $variant]
        | [.manifests[] | select(.platform.os == $os and .platform.architecture == $arch
            and ($variant == null or .platform.variant == $variant))][0].digest // empty
        ' <<< "$manifest")
      if [[ -z "$digest" ]]; then
        warn "${ref} has no ${platform} image; set image-platform to the servers' platform"
        return 1
      fi
    else
      digest=$(jq -r '.digest // empty' <<< "$manifest")
    fi
    [[ "$digest" =~ $DIGEST_RE ]] || return 1
    printf '%s\t%s\t%s\t%s\n' "$ref" "$digest" "$index" "$platform" >> "$WORK/digests.tsv"
  fi
  printf '%s' "$digest"
}

notice() {
  echo "::notice title=SBOM::$(escape "$@")"
}

# A tag the image could move away from: anything but a digest or a commit-SHA tag.
is_mutable_ref() {
  local ref=$1 last tag
  [[ "$ref" == *@sha256:* ]] && return 1
  last="${ref##*/}"
  [[ "$last" == *:* ]] || return 0
  tag="${last##*:}"
  [[ ! "$tag" =~ ^[0-9a-f]{7,40}$ ]]
}

# Names (never values) of ENV variables that look like secrets, from an image config JSON
# on stdin. Public build-time prefixes and base-image signing keys are not secrets.
secret_env_names() {
  jq -r '(.config.Env // [])[] | split("=")[0]' \
    | grep -iE '(SECRET|PASSWORD|PASSWD|TOKEN|PRIVATE_KEY|API_KEY|ACCESS_KEY|CREDENTIAL|DATABASE_URL|_DSN$)' \
    | grep -vE '^(NEXT_PUBLIC_|VITE_|PUBLIC_|REACT_APP_|EXPO_PUBLIC_)' \
    | grep -vxE 'GPG_KEY' \
    | sort -u | paste -sd, -
}

check_secret_env() {
  local comp=$1 key=$2 names
  names=$(docker buildx imagetools inspect "$key" --format '{{json .Image}}' </dev/null \
    2>/dev/null | secret_env_names) || return 0
  if [[ -n "$names" ]]; then
    warn "'${comp}' (${key}) has secret-looking ENV variables baked into the image: ${names}. Anyone who can pull it can read them; pass them at runtime instead."
  fi
}

# Records which platform was scanned and, for a multi-arch image, its index digest.
annotate_image() {
  local file=$1 ref=$2 index platform
  index=$(awk -F '\t' -v r="$ref" '$1 == r { print $3; exit }' "$WORK/digests.tsv")
  platform=$(awk -F '\t' -v r="$ref" '$1 == r { print $4; exit }' "$WORK/digests.tsv")
  jq -c --arg i "$index" --arg p "$platform" '
    .metadata.properties = ((.metadata.properties // [])
      + (if $i != "" then [{name: "vizzhub:platform", value: $p},
                           {name: "vizzhub:index-digest", value: $i}] else [] end))' \
    "$file" > "$file.tmp" && mv "$file.tmp" "$file"
}

# Components this run means to upload, sent with every SBOM so VizzHub can tell a
# partial upload (one image failed) from a complete one.
write_expected() {
  local source_comp=${SBOM_SOURCE_COMPONENT:-}
  {
    [[ ! -f "$TARGETS" ]] || cut -f1 "$TARGETS"
    if [[ -n "${SBOM_SOURCE_PATH:-}" && "$source_comp" =~ $COMPONENT_RE ]]; then
      echo "$source_comp"
    fi
  } | sort -u | paste -sd, - > "$WORK/expected"
}

record_upload() {
  local kind=$1 comp=$2 image=$3 digest=$4 file=$5 count
  if awk -F '\t' -v c="$comp" -v d="$digest" '$2 == c && $4 == d { f = 1 } END { exit !f }' \
    "$UPLOADS"; then
    return 0
  fi
  if ! count=$(jq 'def flat: .[] | ., ((.components // []) | flat);
    [.components // [] | flat] | length' "$file") || [[ ! "$count" =~ ^[0-9]+$ ]]; then
    skip "the SBOM for '${comp}' is not valid JSON; skipped"
    return 0
  fi
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$kind" "$comp" "$image" "$digest" "$file" "$count" \
    >> "$UPLOADS"
  echo "SBOM ready: ${comp} ${image}@${digest} (${count} components)"
}

# Adds the source components missing from the image SBOM, tagged vizzhub:origin=source.
# Duplicate = same purl, or same lowercase name@version when the source entry has no purl.
merge_source() {
  jq -c --slurpfile src "$WORK/source.cdx.json" '
    def key: if (.purl // "") != "" then "purl:" + .purl
             else "nv:" + (((.name // "") + "@" + (.version // "")) | ascii_downcase) end;
    def nvkey: "nv:" + (((.name // "") + "@" + (.version // "")) | ascii_downcase);
    (.components // []) as $img
    | (reduce $img[] as $c ({}; .[$c | key] = true | .[$c | nvkey] = true)) as $seen
    | .components = $img + (
        reduce ($src[0].components // [])[] as $c ({seen: $seen, out: []};
          ($c | key) as $k
          | if .seen[$k] then . else
              .seen[$k] = true
              | .out += [$c
                  | (if has("bom-ref") then .["bom-ref"] = "source:" + .["bom-ref"] else . end)
                  | .properties = ((.properties // [])
                      + [{name: "vizzhub:origin", value: "source"}])]
            end)
        | .out)' "$1"
}

source_only_document() {
  # No timestamp or serial number, so the digest (sha256 of these bytes) is stable per lockfile.
  jq -c 'del(.serialNumber) | del(.metadata.timestamp)
    | .components = [(.components // [])[]
        | .properties = ((.properties // []) + [{name: "vizzhub:origin", value: "source"}])]' \
    "$WORK/source.cdx.json"
}

cmd_scan() {
  local syft=${SBOM_SYFT:-} source_comp=${SBOM_SOURCE_COMPONENT:-} have_source=0 i=0
  local comp ref digest name key base out file merged_into_target=0
  : > "$UPLOADS"
  : > "$WORK/digests.tsv"
  : > "$WORK/scans.tsv"
  mkdir -p "$WORK/out"
  write_expected
  if [[ -n "${SBOM_IMAGE_PLATFORM:-}" && ! "$SBOM_IMAGE_PLATFORM" =~ $PLATFORM_RE ]]; then
    while IFS=$'\t' read -r comp ref <&3; do
      skip "image-platform '${SBOM_IMAGE_PLATFORM}' must look like linux/arm64; no SBOM for '${comp}'"
    done 3< "$TARGETS"
    return 0
  fi
  if [[ -z "$syft" || ! -x "$syft" ]]; then
    while IFS=$'\t' read -r comp ref <&3; do
      skip "Syft is not available; no SBOM for '${comp}'"
    done 3< "$TARGETS"
    [[ -z "${SBOM_SOURCE_PATH:-}" ]] || skip "Syft is not available; source not scanned"
    return 0
  fi

  if [[ -n "$source_comp" && ! "$source_comp" =~ $COMPONENT_RE ]]; then
    skip "source-component '${source_comp}' must match ${COMPONENT_RE}; source skipped"
  elif [[ -n "${SBOM_SOURCE_PATH:-}" ]]; then
    file=$(safe_path "$SBOM_SOURCE_PATH")
    if [[ ! -d "$file" ]]; then
      skip "source-path is not a directory: ${SBOM_SOURCE_PATH}"
    elif "$syft" scan "dir:${file}" -o "cyclonedx-json=$WORK/source.cdx.json" --quiet </dev/null
    then
      have_source=1
      echo "Scanned source $(escape "$SBOM_SOURCE_PATH"): $(jq '.components // [] | length' \
        "$WORK/source.cdx.json") components"
    else
      skip "could not scan source-path ${SBOM_SOURCE_PATH}"
    fi
  fi

  while IFS=$'\t' read -r comp ref <&3; do
    i=$((i + 1))
    if is_mutable_ref "$ref"; then
      notice "'${comp}' is deployed by tag (${ref}): the tag can move, so the image scanned may not be the one running. Deploy by digest or commit-SHA tag."
    fi
    if ! digest=$(resolve_digest "$ref"); then
      skip "could not resolve a digest for ${ref} ('${comp}')"
      continue
    fi
    name=$(image_name "$ref")
    key="${name}@${digest}"
    base=$(awk -F '\t' -v k="$key" '$1 == k { print $2; exit }' "$WORK/scans.tsv")
    if [[ -z "$base" ]]; then
      base="$WORK/image-${i}.cdx.json"
      if ! "$syft" scan "registry:${key}" -o "cyclonedx-json=${base}" --quiet </dev/null; then
        skip "Syft could not scan ${key} ('${comp}')"
        continue
      fi
      annotate_image "$base" "$ref" || warn "could not record the platform of ${key}"
      check_secret_env "$comp" "$key"
      printf '%s\t%s\n' "$key" "$base" >> "$WORK/scans.tsv"
    fi
    out=$base
    if [[ "$have_source" == 1 && ( -z "$source_comp" || "$source_comp" == "$comp" ) ]]; then
      out="$WORK/out/${i}-${comp}.cdx.json"
      if merge_source "$base" > "$out"; then
        merged_into_target=1
      else
        warn "could not merge the source into '${comp}'; uploading the image SBOM alone"
        out=$base
      fi
    fi
    record_upload image "$comp" "$name" "$digest" "$out"
  done 3< "$TARGETS"

  if [[ "$have_source" == 1 && "$merged_into_target" == 0 ]]; then
    if [[ -z "$source_comp" ]]; then
      skip "source was not merged into any image SBOM; set source-component to upload it alone"
    else
      out="$WORK/out/source-${source_comp}.cdx.json"
      if source_only_document > "$out"; then
        record_upload source "$source_comp" "source:${source_comp}" \
          "sha256:$(sha256_file "$out")" "$out"
      else
        skip "could not build the source SBOM for '${source_comp}'"
      fi
    fi
  fi
}

platform_component() {
  jq -nc --arg n "$1" --arg v "$2" '{type: "platform", name: $n, version: $v}'
}

cmd_platform() {
  local env=${SBOM_ENVIRONMENT:-production} comps="$WORK/platform.jsonl" line name version
  local response arn stack doc
  : > "$comps"
  [[ -f "$UPLOADS" ]] || : > "$UPLOADS"
  if [[ ! "$env" =~ $ENVIRONMENT_RE ]]; then
    skip "environment '${env}' is not production[-x] or staging[-x]; platform skipped"
    return 0
  fi
  while IFS= read -r line <&3; do
    line=$(trim "$line")
    [[ -z "$line" || "$line" == \#* ]] && continue
    name=$(trim "${line%%=*}")
    version=$(trim "${line#*=}")
    if [[ "$line" != *=* || -z "$name" || -z "$version" ]]; then
      warn "'platform' lines must be name=version; ignored one"
      continue
    fi
    platform_component "$name" "$version" >> "$comps"
  done 3<<< "${SBOM_PLATFORM:-}"

  if [[ -n "${SBOM_BEANSTALK_ENVIRONMENT:-}" ]]; then
    if ! command -v aws >/dev/null; then
      warn "aws CLI not found; Beanstalk platform not recorded"
    elif ! response=$(aws elasticbeanstalk describe-environments --output json \
      --environment-names "$SBOM_BEANSTALK_ENVIRONMENT" \
      --cli-connect-timeout 10 --cli-read-timeout 30 </dev/null); then
      warn "could not describe the Beanstalk environment; does the job have AWS credentials?"
    else
      arn=$(jq -r '.Environments[0].PlatformArn // empty' <<< "$response")
      stack=$(jq -r '.Environments[0].SolutionStackName // empty' <<< "$response")
      version=${arn##*/}
      if [[ -z "$arn" || -z "$version" || "$version" == "$arn" ]]; then
        warn "Beanstalk environment not found or without a platform version"
      else
        # Branch only (".../platform/<branch>/<version>"): the ARN itself is not recorded.
        jq -nc --arg v "$version" --arg s "$stack" --arg b "$(basename "$(dirname "$arn")")" '
          {type: "platform", name: "aws-elastic-beanstalk-platform", version: $v,
           description: $s,
           properties: [{name: "aws:elasticbeanstalk:solution-stack", value: $s},
                        {name: "aws:elasticbeanstalk:platform-branch", value: $b}]}' \
          >> "$comps"
      fi
    fi
  fi

  if [[ "${SBOM_KUBERNETES:-false}" == true ]]; then
    if ! command -v kubectl >/dev/null; then
      warn "kubectl not found; Kubernetes version not recorded"
    else
      # kubectl exits non-zero when the server is unreachable but still prints the client part.
      version=$(kubectl version -o json --request-timeout=20s </dev/null 2>/dev/null \
        | jq -r '.serverVersion.gitVersion // empty')
      if [[ -n "$version" ]]; then
        platform_component kubernetes "$version" >> "$comps"
      else
        warn "could not read the Kubernetes server version; is kubectl configured?"
      fi
    fi
  fi

  if [[ ! -s "$comps" ]]; then
    skip "no platform information collected; platform document skipped"
    return 0
  fi
  doc="$WORK/out/platform.cdx.json"
  mkdir -p "$WORK/out"
  # Deterministic bytes (no timestamp, no serial number): same platform -> same digest.
  if ! jq -sc '{
      bomFormat: "CycloneDX", specVersion: "1.5", version: 1,
      metadata: {
        tools: {components: [{type: "application", name: "vizzhub-sbom-action"}]},
        component: {type: "platform", name: "platform"}
      },
      components: (unique_by(.name) | map(. + {"bom-ref": ("platform:" + .name)}))
    }' "$comps" > "$doc"; then
    skip "could not build the platform document"
    return 0
  fi
  record_upload platform platform "platform:${env}" "sha256:$(sha256_file "$doc")" "$doc"
}

post_sbom() {
  local comp=$1 image=$2 digest=$3 file=$4 token response
  if [[ -z "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" || -z "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" ]]
  then
    warn "no OIDC token available; the job needs 'permissions: id-token: write'"
    return 1
  fi
  # A fresh token per upload: scans can outlast a token minted at the start.
  token=$(curl -fsS -H "Authorization: bearer ${ACTIONS_ID_TOKEN_REQUEST_TOKEN}" \
    "${ACTIONS_ID_TOKEN_REQUEST_URL}&audience=vizzhub" | jq -r .value) || return 1
  if [[ -z "$token" || "$token" == "null" ]]; then return 1; fi
  echo "::add-mask::$token"
  response=$(gzip -c "$file" | curl -sS --fail-with-body \
    -X POST "${VIZZHUB_URL%/}/api/sbom/ingest" \
    -H "Authorization: Bearer ${token}" \
    -H "Content-Encoding: gzip" \
    -H "Content-Type: application/json" \
    -H "X-Sbom-Image: ${image}" \
    -H "X-Sbom-Digest: ${digest}" \
    -H "X-Sbom-Component: ${comp}" \
    -H "X-Sbom-Expected-Components: $(cat "$WORK/expected" 2>/dev/null)" \
    --data-binary @-) || { print_indented "$response"; return 1; }
  print_indented "$response"
}

cmd_upload() {
  local kind comp image digest file count
  [[ -f "$UPLOADS" ]] || return 0
  while IFS=$'\t' read -r kind comp image digest file count <&3; do
    echo "Uploading ${kind} SBOM '${comp}' (${count} components)"
    if post_sbom "$comp" "$image" "$digest" "$file" </dev/null; then
      echo x >> "$WORK/uploaded"
    else
      skip "upload of '${comp}' to VizzHub failed; the deploy is not affected"
    fi
  done 3< "$UPLOADS"
}

lines() {
  if [[ -f "$1" ]]; then wc -l < "$1" | tr -d ' '; else echo 0; fi
}

cmd_summary() {
  local uploaded skipped results first
  [[ -f "$UPLOADS" ]] || : > "$UPLOADS"
  uploaded=$(lines "$WORK/uploaded")
  skipped=$(lines "$WORK/skipped")
  results="$WORK/results.json"
  jq -R -s -c 'split("\n") | map(select(length > 0) | split("\t")
    | {kind: .[0], component: .[1], image: .[2], digest: .[3], file: .[4],
       components: (.[5] | tonumber)})' "$UPLOADS" > "$results"
  first=$(jq -c '(map(select(.kind == "image")) + .)[0] // {}' "$results")
  if [[ ! -s "$UPLOADS" && "$skipped" == 0 && "${SBOM_GATE_SKIP:-}" != "true" ]]; then
    warn "nothing to scan: no image, source or platform input produced an SBOM"
  fi
  echo "SBOM: ${uploaded} uploaded, ${skipped} skipped, $(lines "$UPLOADS") generated"
  {
    echo "uploaded=${uploaded}"
    echo "skipped=${skipped}"
    echo "results=${results}"
    echo "sbom-file=$(jq -r '.file // empty' <<< "$first")"
    echo "digest=$(jq -r '.digest // empty' <<< "$first")"
    echo "components=$(jq -r '.components // empty' <<< "$first")"
  } >> "${GITHUB_OUTPUT:-/dev/stdout}"
}

# Sets OIDC_ENVIRONMENT to the environment claim of the job's OIDC token, lowercased
# (GitHub names are case-insensitive); empty when the job declares no environment. Fails
# when no token can be requested. Not meant for $(...): the mask must reach the runner.
oidc_environment() {
  local token
  token=$(curl -fsS -H "Authorization: bearer ${ACTIONS_ID_TOKEN_REQUEST_TOKEN}" \
    "${ACTIONS_ID_TOKEN_REQUEST_URL}&audience=vizzhub" | jq -r .value) || return 1
  [[ -n "$token" && "$token" != "null" ]] || return 1
  echo "::add-mask::$token"
  OIDC_ENVIRONMENT=$(jq -rn --arg t "$token" '$t | split(".")[1] | gsub("-"; "+") | gsub("_"; "/")
    | . + ("=" * ((4 - length % 4) % 4)) | @base64d | fromjson | .environment // ""
    | ascii_downcase') || return 1
}

# Decides up front whether this run uploads at all, so a deploy to `dev` or a preview
# costs nothing: VizzHub only accepts production and staging.
cmd_gate() {
  local env
  if [[ "${SBOM_UPLOAD:-true}" != "true" || -z "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ]]; then
    echo "skip=false" >> "${GITHUB_OUTPUT:-/dev/stdout}"
    return 0
  fi
  if ! oidc_environment; then
    echo "skip=false" >> "${GITHUB_OUTPUT:-/dev/stdout}"
    return 0
  fi
  env=$OIDC_ENVIRONMENT
  if [[ "$env" =~ $ENVIRONMENT_RE ]]; then
    echo "Environment: ${env}"
    echo "skip=false" >> "${GITHUB_OUTPUT:-/dev/stdout}"
  else
    echo "::notice title=SBOM::$(escape "environment '${env:-none}' is not production or staging; no SBOM for this deploy")"
    echo "skip=true" >> "${GITHUB_OUTPUT:-/dev/stdout}"
  fi
}

main() {
  if [[ -z "$WORK" || ! -d "$WORK" ]]; then
    warn "SBOM work directory missing; nothing done"
    return 0
  fi
  case "${1:-}" in
    gate) cmd_gate ;;
    collect) cmd_collect ;;
    scan) cmd_scan ;;
    platform) cmd_platform ;;
    upload) cmd_upload ;;
    summary) cmd_summary ;;
    *) warn "unknown SBOM step '${1:-}'" ;;
  esac
  return 0
}

# Sourced by the tests to reach single functions.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi

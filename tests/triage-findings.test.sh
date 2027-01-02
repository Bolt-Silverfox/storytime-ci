#!/usr/bin/env bash
set -uo pipefail

WORKFLOW=${1:-.github/workflows/malware-scan.yml}
[ -f "$WORKFLOW" ] || { echo "no such workflow: $WORKFLOW" >&2; exit 2; }

work=$(mktemp -d) || exit 2
trap 'rm -rf "${work:?}"' EXIT

awk '
  /^      - name: Triage findings/ { step = 1; next }
  step && /^        run: \|$/      { body = 1; next }
  body && /^ {0,9}[^ ]/            { exit }
  body                             { sub(/^          /, ""); print }
' "$WORKFLOW" > "$work/triage.sh"
grep -q '^ALLOW=($' "$work/triage.sh" || { echo "could not extract the triage step from $WORKFLOW" >&2; exit 2; }

# The deep scan reads this file, so its indicator strings are split to keep them from matching.
MODELS='durabletask C2 reference (/v1/''models)'
AUDIO='durabletask C2 reference (/audio.''mp3)'
STAGE2='durabletask C2 reference (/rope.''pyz)'
C2_PRIMARY='durabletask C2 reference (check.git-''service.com)'
C2_SECONDARY='Mini Shai-Hulud C2 domain (t.m-''kosche.com)'
XHR='XMLHttpRequest prototype modification detected - MEDIUM RISK'
WALLET='Ethereum wallet address patterns detected'
ENV_LOW='LOW:Potentially suspicious environment variable access'
EXFIL_HIGH='HIGH:Credential patterns with potential exfiltration'

SENTRY_CJS=node_modules/@sentry/core/build/cjs/tracing/google-genai/constants.js
SENTRY_ESM=node_modules/@sentry/core/build/esm/tracing/google-genai/constants.js
EXPO_AUDIO=node_modules/expo-audio/build/ExpoAudio.js

VERIFIED=(
  "HIGH|$SENTRY_CJS|$MODELS"
  "HIGH|$SENTRY_ESM|$MODELS"
  "HIGH|node_modules/expo-audio/build/ExpoAudio.d.ts|$AUDIO"
  "HIGH|$EXPO_AUDIO|$AUDIO"
  "HIGH|node_modules/expo-audio/src/ExpoAudio.ts|$AUDIO"
  "MEDIUM|node_modules/@protobufjs/fetch/tests/index.js|$XHR"
  "MEDIUM|node_modules/react-native/src/private/devsupport/devmenu/elementinspector/XHRInterceptor.js|$XHR"
  "HIGH|node_modules/@react-native/debugger-frontend/dist/third-party/front_end/third_party/react-devtools/react-devtools.js|$ENV_LOW"
  "HIGH|node_modules/expo-doctor/build/index.js|$ENV_LOW"
  "HIGH|node_modules/firebase/firebase-database.js|$ENV_LOW"
  "HIGH|node_modules/firebase/firebase-firestore-pipelines.js|$ENV_LOW"
  "HIGH|node_modules/firebase/firebase-firestore.js|$ENV_LOW"
  "HIGH|node_modules/jimp-compact/dist/jimp.js|$ENV_LOW"
  "HIGH|node_modules/react-devtools-core/dist/standalone.js|$ENV_LOW"
)

pass=0; fail=0

triage() {
  : > "$work/summary.md"
  out=$(cd "$work" && GITHUB_STEP_SUMMARY="$work/summary.md" bash --noprofile --norc -e -o pipefail triage.sh 2>&1)
  got=$?
}

report() {
  local ok=$1 name=$2
  if [ "$ok" = yes ]; then
    pass=$((pass+1)); printf 'PASS  %s (exit %s)\n' "$name" "$got"
  else
    fail=$((fail+1)); printf 'FAIL  %s (exit %s)\n' "$name" "$got"
    printf '%s\n' "$out" | sed 's/^/        | /'
  fi
}

findings() {
  printf '%s\n' "$@" | jq -R -n '
    { schema_version: "1.0",
      findings: [ inputs | split("|") | { severity: .[0], file: .[1], line: null, message: .[2] } ] }
  ' > "$work/findings.json"
}

passes_with() {
  local name=$1 counts=$2 ok=no; shift 2
  findings "$@"; triage
  [ "$got" -eq 0 ] && [[ "$out" == *"OK — no unresolved high-risk indicators ($counts)."* ]] && ok=yes
  report "$ok" "$name"
}

advisory() {
  passes_with "$1" "medium=1 low=0 suppressed=0" "$2"
}

blocks() {
  local name=$1 finding=$2 ok=no file msg; shift 2
  file=${finding#*|}; msg=${file#*|}; file=${file%%|*}
  findings "$finding" "$@"; triage
  [ "$got" -eq 1 ] && [[ "$out" == *"::error::1 unresolved HIGH-risk"* ]] \
    && grep -qxF "$file — $msg" "$work/summary.md" && ok=yes
  report "$ok" "$name"
}

fails_closed() {
  local name=$1 ok=no
  triage
  [ "$got" -ne 0 ] && [[ "$out" != *"OK — no unresolved"* ]] && ok=yes
  report "$ok" "$name"
}

for v in "${VERIFIED[@]}"; do
  file=${v#*|}; file=${file%%|*}
  passes_with "suppressed: $file" "medium=0 low=0 suppressed=1" "$v"
done
passes_with "suppressed: every verified finding in one report" \
  "medium=0 low=0 suppressed=${#VERIFIED[@]}" "${VERIFIED[@]}"

for msg in "$MODELS" "$AUDIO" "$STAGE2" "$ENV_LOW"; do
  blocks "blocks another package: $msg" "HIGH|node_modules/other-pkg/index.js|$msg"
done
advisory "advisory, not suppressed, in another package: $XHR" "MEDIUM|node_modules/other-pkg/index.js|$XHR"

for file in \
  src/not_node_modules/expo-audio/build/ExpoAudio.js \
  node_modules/expo-audio/build/ExpoAudio.js.evil.js \
  vendor/node_modules/expo-audio/build/ExpoAudio.js \
  node_modules/other-pkg/node_modules/expo-audio/build/ExpoAudio.js \
  node_modules/.pnpm/expo-audio@1.0.0/node_modules/expo-audio/build/ExpoAudio.js
do
  blocks "blocks a path that only contains a reviewed one: $file" "HIGH|$file|$AUDIO"
done

while read -r pkg file msg; do
  store="node_modules/.pnpm/${pkg//\//+}@1.0.0/node_modules"
  for at in "$store/$pkg/$file" "node_modules/$pkg/$file"; do
    passes_with "suppressed: $at" "medium=0 low=0 suppressed=1" "MEDIUM|$at|$msg"
  done
  for at in \
    "src/$pkg/$file" \
    "src/not_node_modules/$pkg/$file" \
    "vendor/node_modules/$pkg/$file" \
    "vendor/$store/$pkg/$file" \
    "node_modules/$pkg-plus/$file" \
    "node_modules/other-pkg/$pkg/$file" \
    "node_modules/other-pkg/node_modules/$pkg/$file" \
    "node_modules/.pnpm/other-pkg@1.0.0/node_modules/other-pkg/node_modules/$pkg/$file"
  do
    advisory "not suppressed: $at" "MEDIUM|$at|$msg"
  done
done <<PACKAGES
formdata-polyfill FormData.js $XHR
@amplitude/analytics-core lib/cjs/observers/network.js $XHR
@noble/ed25519 index.js $WALLET
@faker-js/faker dist/index.js $WALLET
PACKAGES

blocks "blocks a lookalike package name" "HIGH|node_modules/expo-audio-plus/build/ExpoAudio.js|$AUDIO"
blocks "blocks an unreviewed file in expo-audio" "HIGH|node_modules/expo-audio/build/index.js|$AUDIO"
blocks "blocks an unreviewed file in @sentry/core" "HIGH|node_modules/@sentry/core/build/cjs/index.js|$MODELS"
blocks "blocks first-party source" "HIGH|src/player.ts|$AUDIO"

for file in "$SENTRY_CJS" "$SENTRY_ESM" "$EXPO_AUDIO"; do
  blocks "blocks the primary C2 host in $file" "HIGH|$file|$C2_PRIMARY"
  blocks "blocks the secondary C2 host in $file" "HIGH|$file|$C2_SECONDARY"
  blocks "blocks the stage-2 path in $file" "HIGH|$file|$STAGE2"
done
blocks "blocks the audio path in @sentry/core" "HIGH|$SENTRY_ESM|$AUDIO"
blocks "blocks the models path in expo-audio" "HIGH|$EXPO_AUDIO|$MODELS"
blocks "blocks an exfiltration hit in a file allowed for env access" \
  "HIGH|node_modules/jimp-compact/dist/jimp.js|$EXFIL_HIGH"
blocks "blocks a real hit listed among every verified finding" \
  "HIGH|$EXPO_AUDIO|$C2_PRIMARY" "${VERIFIED[@]}"

rm -f "$work/findings.json"
fails_closed "fails closed: findings.json missing"
for json in '' 'not json' '{"findings":[' '{}' '[]' '{"findings":null}' '{"findings":{}}' '{"findings":["text"]}'; do
  printf '%s' "$json" > "$work/findings.json"
  fails_closed "fails closed: '$json'"
done

echo
echo "passed: $pass   failed: $fail"
[ "$fail" -eq 0 ]

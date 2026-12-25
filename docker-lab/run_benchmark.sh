#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

COMPOSE_FILE="$ROOT_DIR/docker-lab/docker-compose.yml"
ENV_FILE="$ROOT_DIR/docker-lab/.env"
ENV_EXAMPLE="$ROOT_DIR/docker-lab/.env.example"
REPORTS_DIR="$ROOT_DIR/docker-lab/reports"
APP_PACKAGE="com.av19.netanalyzer"

if [[ ! -f "$ENV_FILE" ]]; then
  if [[ -f "$ENV_EXAMPLE" ]]; then
    echo "==> WARNING: docker-lab/.env not found. Copying docker-lab/.env.example -> docker-lab/.env (adjust LAN_PARENT_IFACE/subnet if needed)." >&2
    cp "$ENV_EXAMPLE" "$ENV_FILE"
  else
    echo "ERROR: Missing docker-lab/.env and docker-lab/.env.example." >&2
    exit 1
  fi
fi

PROFILE=""
PROBES_ONLY=false
SKIP_UNIT_TESTS=false
SKIP_NMAP=false
KEEP_LAB=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile)
      PROFILE="${2:-}"
      shift 2
      ;;
    --probes-only)
      PROBES_ONLY=true
      shift
      ;;
    --skip-unit-tests)
      SKIP_UNIT_TESTS=true
      shift
      ;;
    --skip-nmap)
      SKIP_NMAP=true
      shift
      ;;
    --keep-lab)
      KEEP_LAB=true
      shift
      ;;
    *)
      echo "Unknown argument: $1" >&2
      echo "Usage: $0 [--profile <name>] [--probes-only] [--skip-unit-tests] [--skip-nmap] [--keep-lab]" >&2
      exit 2
      ;;
  esac
done

# Auto-select JDK 21/17 if default JDK is unsupported by Gradle 8.13 (e.g. JDK 27)
GRADLE_JAVA_ARG=""
if [[ -d "/usr/lib/jvm/java-21-openjdk" ]]; then
  GRADLE_JAVA_ARG="-Dorg.gradle.java.home=/usr/lib/jvm/java-21-openjdk"
elif [[ -d "/usr/lib/jvm/java-17-openjdk" ]]; then
  GRADLE_JAVA_ARG="-Dorg.gradle.java.home=/usr/lib/jvm/java-17-openjdk"
fi

echo "==> Checking connected Android device via ADB..."
adb get-state >/dev/null
prepare_device() {
  adb shell input keyevent KEYCODE_WAKEUP >/dev/null 2>&1 || true

  # Grant runtime permissions needed by ScanService on Android 6–17
  adb shell pm grant "$APP_PACKAGE" android.permission.ACCESS_FINE_LOCATION >/dev/null 2>&1 || true
  adb shell pm grant "$APP_PACKAGE" android.permission.ACCESS_COARSE_LOCATION >/dev/null 2>&1 || true
  adb shell pm grant "$APP_PACKAGE" android.permission.POST_NOTIFICATIONS >/dev/null 2>&1 || true
  adb shell pm grant "$APP_PACKAGE" android.permission.NEARBY_WIFI_DEVICES >/dev/null 2>&1 || true
  adb shell pm grant "$APP_PACKAGE" android.permission.ACCESS_LOCAL_NETWORK >/dev/null 2>&1 || true
}

prepare_device

if [[ "$SKIP_UNIT_TESTS" == false ]]; then
  echo "==> Step 1/5: Running JVM unit tests..."
  ./gradlew testDebugUnitTest ${GRADLE_JAVA_ARG:+"$GRADLE_JAVA_ARG"}
else
  echo "==> Step 1/5: Skipping JVM unit tests."
fi

cleanup() {
  if [[ "$KEEP_LAB" == false ]]; then
    echo "==> Cleaning up Docker lab..."
    docker compose -f "$COMPOSE_FILE" down >/dev/null 2>&1 || true
  else
    echo "==> Keeping Docker lab running (--keep-lab)."
  fi
}
trap cleanup EXIT

echo "==> Step 2/5: Starting Docker macvlan lab..."
docker compose -f "$COMPOSE_FILE" up -d --build

if [[ "$SKIP_NMAP" == false ]]; then
  echo "==> Step 3/5: Verifying lab devices with nmap..."
  docker compose -f "$COMPOSE_FILE" --profile verify run --rm --build lab-verifier
else
  echo "==> Step 3/5: Skipping nmap verification."
fi

TEST_EXIT=0
if [[ "$PROBES_ONLY" == true ]]; then
  PROBE_GRADLE_ARGS=(
    connectedDebugAndroidTest
    "-Pandroid.testInstrumentationRunnerArguments.class=com.av19.netanalyzer.PortProbesInstrumentedTest"
  )
  if [[ -n "$GRADLE_JAVA_ARG" ]]; then
    PROBE_GRADLE_ARGS+=("$GRADLE_JAVA_ARG")
  fi
  ./gradlew "${PROBE_GRADLE_ARGS[@]}" || TEST_EXIT=$?
  exit "$TEST_EXIT"
fi

echo "==> Step 4/5: Running instrumented benchmark on connected phone..."
adb logcat -c >/dev/null 2>&1 || true

GRADLE_ARGS=(
  connectedDebugAndroidTest
  "-Pandroid.testInstrumentationRunnerArguments.class=com.av19.netanalyzer.LabBenchmarkInstrumentedTest"
)
if [[ -n "$PROFILE" ]]; then
  GRADLE_ARGS+=("-Pandroid.testInstrumentationRunnerArguments.profile=$PROFILE")
fi
if [[ -n "$GRADLE_JAVA_ARG" ]]; then
  GRADLE_ARGS+=("$GRADLE_JAVA_ARG")
fi

./gradlew "${GRADLE_ARGS[@]}" || TEST_EXIT=$?

if [[ -z "$PROFILE" ]]; then
  echo "==> Running port probes instrumented tests (HTTP/HTTPS, SSH 22, Telnet/AVR 23)..."
  prepare_device
  PROBE_GRADLE_ARGS=(
    connectedDebugAndroidTest
    "-Pandroid.testInstrumentationRunnerArguments.class=com.av19.netanalyzer.PortProbesInstrumentedTest"
  )
  if [[ -n "$GRADLE_JAVA_ARG" ]]; then
    PROBE_GRADLE_ARGS+=("$GRADLE_JAVA_ARG")
  fi
  ./gradlew "${PROBE_GRADLE_ARGS[@]}" || TEST_EXIT=$?
fi

echo "==> Step 5/5: Extracting benchmark report..."
mkdir -p "$REPORTS_DIR"
EXTRACTED=false
if adb logcat -d -s LAB_BENCHMARK_REPORT:I 2>/dev/null | python3 -c '
import json, sys
collecting = False
chunks = []
for line in sys.stdin:
    idx = line.find("LAB_BENCHMARK_REPORT:")
    if idx < 0:
        continue
    msg = line[idx + len("LAB_BENCHMARK_REPORT:"):].strip()
    if msg == "BEGIN":
        collecting = True
        chunks = []
    elif msg == "END":
        break
    elif collecting and msg.startswith("CHUNK:"):
        chunks.append(msg[len("CHUNK:"):])
if not chunks:
    sys.exit(1)
data = json.loads("".join(chunks))
print(json.dumps(data, indent=2, ensure_ascii=False))
' > "$REPORTS_DIR/latest_report.json"; then
  EXTRACTED=true
elif adb shell run-as "$APP_PACKAGE" cat files/lab_benchmark_results.json > "$REPORTS_DIR/latest_report.json" 2>/dev/null; then
  EXTRACTED=true
fi

if [[ "$EXTRACTED" == true ]]; then
  python3 "$ROOT_DIR/docker-lab/format_benchmark_report.py" \
    "$REPORTS_DIR/latest_report.json" \
    --md-out "$REPORTS_DIR/latest_report.md" \
    --csv-out "$REPORTS_DIR/history.csv" || true
else
  rm -f "$REPORTS_DIR/latest_report.json"
  echo "WARNING: Could not extract benchmark report from logcat or device." >&2
fi

exit "$TEST_EXIT"

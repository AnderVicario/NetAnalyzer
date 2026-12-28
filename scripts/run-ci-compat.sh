#!/usr/bin/env bash
set -euo pipefail

mkdir -p app/build/outputs

SIM_SCRIPT=/tmp/ci_sim_server.py
SIM_LOG=/tmp/ci_sim_server.log
LOGCAT_FILE=app/build/outputs/ci-compat-logcat.log
SIM_PID=""

cleanup() {
  adb logcat -d > "$LOGCAT_FILE" 2>/dev/null || true
  if [ -n "$SIM_PID" ]; then
    kill "$SIM_PID" 2>/dev/null || true
    wait "$SIM_PID" 2>/dev/null || true
  fi
  rm -f "$SIM_SCRIPT"
}
trap cleanup EXIT

cat <<'EOF' > "$SIM_SCRIPT"
import http.server
import socketserver
import threading


class SimHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"NetAnalyzer CI target\n"
        self.send_response(200)
        self.send_header("Server", "NetAnalyzer-CI-Sim/1.0")
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Server", "NetAnalyzer-CI-Sim/1.0")
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format, *args):
        pass


class ReusableThreadingTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve(port):
    with ReusableThreadingTCPServer(("127.0.0.1", port), SimHandler) as httpd:
        httpd.serve_forever()


t1 = threading.Thread(target=serve, args=(8080,), daemon=True)
t2 = threading.Thread(target=serve, args=(8081,), daemon=True)
t1.start()
t2.start()
t1.join()
EOF

python3 "$SIM_SCRIPT" >"$SIM_LOG" 2>&1 </dev/null &
SIM_PID=$!

for port in 8080 8081; do
  ready=0
  for _ in $(seq 1 20); do
    if curl -sf -I "http://127.0.0.1:${port}/" >/dev/null; then
      echo "Mock server listening on 127.0.0.1:${port}"
      ready=1
      break
    fi
    sleep 0.5
  done
  if [ "$ready" -ne 1 ]; then
    echo "ERROR: Mock server failed to start on 127.0.0.1:${port}" >&2
    cat "$SIM_LOG" >&2 || true
    exit 1
  fi
done

echo "=== Emulator network interfaces ==="
adb shell ip addr 2>/dev/null || true
echo "=== Emulator routing table ==="
adb shell ip route 2>/dev/null || true

adb logcat -c 2>/dev/null || true

./gradlew connectedDebugAndroidTest --stacktrace \
  -Pandroid.testInstrumentationRunnerArguments.class=com.av19.netanalyzer.CiCompatibilityInstrumentedTest \
  -Pandroid.testInstrumentationRunnerArguments.expectedHost=10.0.2.2 \
  -Pandroid.testInstrumentationRunnerArguments.expectedPorts=8080,8081 \
  -Pandroid.testInstrumentationRunnerArguments.minDevices=1

#!/usr/bin/env bash
set -euo pipefail
PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR/backend"
if command -v mvn >/dev/null 2>&1; then
  MAVEN_BIN="$(command -v mvn)"
elif [ -x "$PROJECT_DIR/.tools/apache-maven-3.9.9/bin/mvn" ]; then
  MAVEN_BIN="$PROJECT_DIR/.tools/apache-maven-3.9.9/bin/mvn"
else
  echo 'Cần Maven 3.9+ (hoặc mở backend/pom.xml bằng IntelliJ và chạy CipherApplication).'
  exit 1
fi
"$MAVEN_BIN" -Dmaven.repo.local="$PROJECT_DIR/.cache/m2" -q package
exec java -jar target/mba-cipher-1.0.0.jar

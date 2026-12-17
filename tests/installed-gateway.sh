#!/usr/bin/env bash
set -euo pipefail

repository_root="$(cd "$(dirname "$0")/.." && pwd -P)"
fixture_root="$(mktemp -d)"
trap 'rm -rf "$fixture_root"' EXIT
application_root="$fixture_root/application with spaces"
runtime_bin="$fixture_root/runtime bin"
tools_bin="$fixture_root/tools"
make_command="$(command -v make)"
git_command="$(command -v git)"
mkdir -p "$application_root" "$runtime_bin" "$tools_bin"
cp "$repository_root/Makefile" "$application_root/Makefile"
mkdir -p "$application_root/deployment" "$application_root/.mprlab/deploy"
git -C "$application_root" init --quiet
application_root="$(cd "$application_root" && pwd -P)"
ln -s "$git_command" "$tools_bin/git"
ln -s "$(command -v dirname)" "$tools_bin/dirname"
ln -s "$(command -v bash)" "$tools_bin/bash"

# The application Makefile is real. Only its external FWD dependency is controlled.
cat > "$fixture_root/gateway.c" <<'C'
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv) {
    char directory[4096];
    if (getcwd(directory, sizeof(directory)) == NULL) return 1;
    printf("cwd=%s\n", directory);
    for (int index = 1; index < argc; index++) printf("arg=%s\n", argv[index]);
    const char *operator_root = getenv("FWD_OPERATOR_ROOT");
    printf("operator=%s\n", operator_root == NULL ? "" : operator_root);
    // FWD alone reads the environment file that the manifest selects.
    if (getenv("DEPLOY_ENV_FILE_FIXTURE") != NULL) return 43;
    if (getenv("TEST_FWD_FAILURE") != NULL) {
        fprintf(stderr, "fwd fixture failure\n");
        return 42;
    }
    return 0;
}
C
cc "$fixture_root/gateway.c" -o "$runtime_bin/fwd"
unset FWD_EXECUTABLE MAKEFLAGS MFLAGS MAKEOVERRIDES TEST_FWD_FAILURE DEPLOY_ENV_FILE_FIXTURE
export FWD_OPERATOR_ROOT="$fixture_root/operator with spaces"

mkdir -p "$FWD_OPERATOR_ROOT"
printf 'export DEPLOY_ENV_FILE_FIXTURE=read\n' > "$application_root/.mprlab/deploy/.env"
for selection in path explicit; do
  arguments=()
  command_path="$runtime_bin:$tools_bin"
  if [ "$selection" = explicit ]; then
    arguments+=("FWD_EXECUTABLE=$runtime_bin/fwd")
    command_path="$tools_bin"
  fi
  expected="$(printf 'cwd=%s\narg=deploy\narg=--app-root\narg=%s\noperator=%s' \
    "$application_root" "$application_root" "$FWD_OPERATOR_ROOT")"
  actual="$(PATH="$command_path" "$make_command" --no-print-directory -s -C "$application_root" deploy \
    "GO=$runtime_bin/fwd" "${arguments[@]}")"
  if [ "$actual" != "$expected" ]; then printf 'Unexpected FWD delegation (%s)\n%s\n' "$selection" "$actual" >&2; exit 1; fi

  arguments=()
  missing_command=fwd
  if [ "$selection" = explicit ]; then
    missing_command="$fixture_root/missing runtime"
    arguments+=("FWD_EXECUTABLE=$missing_command")
  fi
  status=0
  PATH="$tools_bin" "$make_command" --no-print-directory -s -C "$application_root" deploy "${arguments[@]}" > "$fixture_root/deploy-missing.log" 2>&1 || status=$?
  [ "$status" -eq 2 ]
  grep -F "exec: $missing_command:" "$fixture_root/deploy-missing.log" >/dev/null
  if grep -F 'arg=' "$fixture_root/deploy-missing.log"; then exit 1; fi
done
status=0
TEST_FWD_FAILURE=1 PATH="$runtime_bin:$tools_bin" "$make_command" --no-print-directory -s -C "$application_root" deploy \
  "GO=$runtime_bin/fwd" > "$fixture_root/deploy-failure.log" 2>&1 || status=$?
[ "$status" -eq 2 ]
grep -F 'fwd fixture failure' "$fixture_root/deploy-failure.log" >/dev/null
grep -F 'Error 42' "$fixture_root/deploy-failure.log" >/dev/null

for operation in release publish; do
  status=0
  PATH="$runtime_bin:$tools_bin" "$make_command" --no-print-directory -s -C "$application_root" "$operation" > "$fixture_root/removed-$operation.log" 2>&1 || status=$?
  if [ "$status" -ne 2 ]; then
    printf 'Removed production target %s returned status %s\n' "$operation" "$status" >&2
    exit 1
  fi
  grep -F "No rule to make target" "$fixture_root/removed-$operation.log" >/dev/null
  if grep -F 'arg=' "$fixture_root/removed-$operation.log"; then exit 1; fi
done

printf 'Installed FWD Make integration passed.\n'

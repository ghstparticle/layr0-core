#!/usr/bin/env bash
# Regression tests for the dirty-tree guard and disposable-copy isolation in
# stress/harness/teeth.sh. Runs entirely inside disposable temp git repos with
# repository-local Git env vars cleared; never modifies the caller's repository.
# Run: bash scripts/tests/test_teeth_dirty_guard.sh
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)" || { echo "FATAL: cannot resolve script dir" >&2; exit 1; }
REAL_REPO="$(cd "$HERE/../.." && pwd -P)" || { echo "FATAL: cannot resolve repo root" >&2; exit 1; }
TEETH="$REAL_REPO/stress/harness/teeth.sh"
[ -f "$TEETH" ] || { echo "FATAL: missing $TEETH" >&2; exit 1; }
REAL_CARGO="$(command -v cargo || true)"

# Clear every Git repository-local environment variable so an inherited
# GIT_DIR / GIT_WORK_TREE / GIT_INDEX_FILE can never redirect fixture commands
# into the caller's repository.
local_git_vars="$(git rev-parse --local-env-vars)" || { echo "FATAL: git rev-parse --local-env-vars failed" >&2; exit 1; }
while IFS= read -r git_var; do
  [ -n "$git_var" ] && unset "$git_var"
done <<< "$local_git_vars"
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_PREFIX

WORK="$(mktemp -d)" || { echo "FATAL: mktemp -d failed" >&2; exit 1; }
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0
ok()   { PASS=$((PASS+1)); echo "ok   [$1]"; }
fail() { FAIL=$((FAIL+1)); echo "FAIL [$1]${2:+ — $2}"; }

make_fixture_repo() {
  local dir="$1"
  mkdir -p "$dir/src/protocol" "$dir/sdk/src" "$dir/layr0/src" "$dir/stress/harness" || {
    echo "FATAL: mkdir failed for fixture $dir" >&2
    exit 1
  }
  cp "$TEETH" "$dir/stress/harness/teeth.sh" || { echo "FATAL: cp teeth.sh failed" >&2; exit 1; }
  chmod +x "$dir/stress/harness/teeth.sh" || { echo "FATAL: chmod teeth.sh failed" >&2; exit 1; }
  printf 'fn core() {}\n'  > "$dir/src/lib.rs"
  printf 'pub fn wire_val() -> u16 { let reserved = u16::from_be_bytes([0, 1]); reserved }\n' > "$dir/src/protocol/wire.rs"
  printf 'fn sdk() {}\n'   > "$dir/sdk/src/lib.rs"
  printf 'fn layr0() {}\n' > "$dir/layr0/src/lib.rs"
  printf 'readme\n'        > "$dir/README.md"
  printf '*.ign\n'         > "$dir/.gitignore"
  (
    set -euo pipefail
    cd "$dir"
    expected_top="$(pwd -P)"
    git init -q -b main .
    actual_top="$(git rev-parse --show-toplevel)"
    actual_top="$(cd "$actual_top" && pwd -P)"
    if [ "$actual_top" != "$expected_top" ]; then
      echo "FATAL: fixture root mismatch: expected $expected_top, got $actual_top" >&2
      exit 1
    fi
    git config user.name "Test Fixture"
    git config user.email "test@example.invalid"
    git add -A
    git commit -q -m "initial fixture"
  ) || {
    echo "FATAL: fixture setup failed for $dir" >&2
    exit 1
  }
}

check_dirty_dir() {
  local name="$1"
  local relpath="$2"
  local mode="$3" # unstaged | staged | untracked | untracked_hidden_cfg
  local repo="$WORK/repo_${name}_${mode}"
  make_fixture_repo "$repo"

  local sentinel="UNCOMMITTED_SENTINEL_${name}_${mode}"
  case "$mode" in
    unstaged)
      printf '// %s\n' "$sentinel" >> "$repo/$relpath"
      ;;
    staged)
      printf '// %s\n' "$sentinel" >> "$repo/$relpath"
      git -C "$repo" add "$relpath" || { echo "FATAL: git add failed" >&2; exit 1; }
      ;;
    untracked)
      printf '// %s\n' "$sentinel" > "$repo/$relpath"
      ;;
    untracked_hidden_cfg)
      git -C "$repo" config status.showUntrackedFiles no || { echo "FATAL: git config failed" >&2; exit 1; }
      printf '// %s\n' "$sentinel" > "$repo/$relpath"
      ;;
  esac

  local stderr_file="$WORK/stderr_${name}_${mode}.txt"
  ( cd "$repo" && bash stress/harness/teeth.sh "nonexistent_target_for_guard_test" >/dev/null 2>"$stderr_file" )
  local rc=$?

  if [ "$rc" -eq 0 ]; then
    fail "${name}/${mode}: exit non-zero" "got exit 0"
  else
    ok "${name}/${mode}: exit non-zero (rc=$rc)"
  fi

  if grep -q "$relpath" "$stderr_file"; then
    ok "${name}/${mode}: stderr lists $relpath"
  else
    fail "${name}/${mode}: stderr lists $relpath" "stderr was: $(cat "$stderr_file")"
  fi

  if grep -q "$sentinel" "$repo/$relpath" 2>/dev/null; then
    ok "${name}/${mode}: uncommitted edit preserved"
  else
    fail "${name}/${mode}: uncommitted edit preserved" "edit in $relpath was wiped"
  fi
}

check_dirty_dir "src"       "src/lib.rs"          "unstaged"
check_dirty_dir "sdk_src"   "sdk/src/lib.rs"      "unstaged"
check_dirty_dir "layr0_src" "layr0/src/lib.rs"    "unstaged"
check_dirty_dir "src"       "src/lib.rs"          "staged"
check_dirty_dir "layr0_src" "layr0/src/extra.rs"  "untracked"
check_dirty_dir "src"       "src/hidden.rs"       "untracked_hidden_cfg"
check_dirty_dir "sdk_src"   "sdk/src/hidden.rs"   "untracked_hidden_cfg"
check_dirty_dir "layr0_src" "layr0/src/hidden.rs" "untracked_hidden_cfg"

# Clean tracked dirs (even with an unrelated README edit AND a gitignored file in src/)
# pass the guard, keeping ignored files distinct from untracked files.
repo_clean="$WORK/repo_clean"
make_fixture_repo "$repo_clean"
printf 'local note\n' >> "$repo_clean/README.md"
printf 'ignored cache\n' > "$repo_clean/src/local.ign"
stderr_clean="$WORK/stderr_clean.txt"
( cd "$repo_clean" && bash stress/harness/teeth.sh "nonexistent_target_for_guard_test" >/dev/null 2>"$stderr_clean" )
rc_clean=$?
if [ "$rc_clean" -eq 0 ] && grep -q "local note" "$repo_clean/README.md" && grep -q "ignored cache" "$repo_clean/src/local.ign"; then
  ok "clean guarded dirs: allowed with README edit and ignored file preserved"
else
  fail "clean guarded dirs" "rc=$rc_clean stderr=$(cat "$stderr_clean")"
fi

# Post-preflight edits made during a real target injection must survive in all three trees,
# and the real worktree's wire.rs must never be mutated (all mutations happen in the disposable copy).
repo_post="$WORK/repo_post_preflight"
make_fixture_repo "$repo_post"
fakebin="$WORK/fakebin"
fakehome="$WORK/fakehome"
mkdir -p "$fakebin" "$fakehome" || { echo "FATAL: mkdir fakebin failed" >&2; exit 1; }
cat > "$fakebin/cargo" <<'CARGOEOF'
#!/usr/bin/env bash
set -euo pipefail
# Verify injection ran inside disposable copy, not the user's worktree.
cur_dir="$(pwd -P)"
repo_dir="$(cd "$TEST_REAL_FIXTURE_REPO" && pwd -P)"
if [ "$cur_dir" = "$repo_dir" ]; then
  echo "ERROR: cargo ran directly inside user worktree" >&2
  exit 1
fi
grep -q "from_le_bytes" "src/protocol/wire.rs" || { echo "ERROR: mutation missing in disposable copy" >&2; exit 1; }
grep -q "from_be_bytes" "$repo_dir/src/protocol/wire.rs" || { echo "ERROR: user worktree wire.rs was mutated" >&2; exit 1; }
# Simulate concurrent user edits made AFTER preflight in all three guarded trees.
printf '// POST_PREFLIGHT_SRC\n'   >> "$repo_dir/src/lib.rs"
printf '// POST_PREFLIGHT_SDK\n'   >> "$repo_dir/sdk/src/lib.rs"
printf '// POST_PREFLIGHT_LAYR0\n' >> "$repo_dir/layr0/src/lib.rs"
echo "DIFFERENTIAL panic simulated"
exit 1
CARGOEOF
chmod +x "$fakebin/cargo"

stderr_post="$WORK/stderr_post.txt"
stdout_post="$WORK/stdout_post.txt"
(
  cd "$repo_post" &&
  HOME="$fakehome" PATH="$fakebin:$PATH" TEST_REAL_FIXTURE_REPO="$repo_post" \
    bash stress/harness/teeth.sh "d_wire_two" >"$stdout_post" 2>"$stderr_post"
)
rc_post=$?
if [ "$rc_post" -eq 0 ] \
  && grep -q "POST_PREFLIGHT_SRC" "$repo_post/src/lib.rs" \
  && grep -q "POST_PREFLIGHT_SDK" "$repo_post/sdk/src/lib.rs" \
  && grep -q "POST_PREFLIGHT_LAYR0" "$repo_post/layr0/src/lib.rs" \
  && grep -q "from_be_bytes" "$repo_post/src/protocol/wire.rs"; then
  ok "post-preflight edits: survive real target mutation and cleanup across all three trees"
else
  fail "post-preflight edits" "rc=$rc_post stdout=$(cat "$stdout_post") stderr=$(cat "$stderr_post")"
fi

# Cross-crate rebuild regression: restoring a mutated file after row 1 MUST advance its mtime
# so Cargo recompiles the dependency for row 2 instead of reusing row 1's mutated artifact.
repo_rebuild="$WORK/repo_cross_crate_rebuild"
make_fixture_repo "$repo_rebuild"
cat > "$repo_rebuild/Cargo.toml" <<'EOF'
[package]
name = "fixture-core"
version = "0.1.0"
edition = "2021"

[lib]
path = "src/lib.rs"
EOF
cat > "$repo_rebuild/src/lib.rs" <<'EOF'
pub mod protocol {
    pub mod wire;
}
EOF
cat > "$repo_rebuild/sdk/Cargo.toml" <<'EOF'
[package]
name = "fixture-sdk"
version = "0.1.0"
edition = "2021"

[dependencies]
fixture-core = { path = ".." }
EOF
cat > "$repo_rebuild/sdk/src/httpsig.rs" <<'EOF'
pub struct Parsed {
    pub raw_params: Option<String>,
}
pub fn sdk_val() -> &'static str {
    let rest = "clean";
    let inner_comps = "mutated";
    let parsed = Parsed {
        raw_params: Some(rest.to_string()),
    };
    if parsed.raw_params.as_deref() == Some("mutated") {
        "mutated"
    } else {
        "clean"
    }
}
EOF
cat > "$repo_rebuild/sdk/src/main.rs" <<'EOF'
mod httpsig;
fn main() {
    println!("CORE={} SDK={}", fixture_core::protocol::wire::wire_val(), httpsig::sdk_val());
}
EOF
(
  set -euo pipefail
  cd "$repo_rebuild"
  git add -A
  # Commit with a backdated timestamp to mirror a real repo whose HEAD predates the run.
  GIT_COMMITTER_DATE="2025-01-01T00:00:00Z" GIT_AUTHOR_DATE="2025-01-01T00:00:00Z" \
    git commit -q -m "two-crate offline rebuild fixture"
) || { echo "FATAL: two-crate fixture commit failed" >&2; exit 1; }

fakebin_rebuild="$WORK/fakebin_rebuild"
rebuild_log="$WORK/rebuild_log.txt"
rebuild_stamp="$WORK/rebuild_row1_stamp"
mkdir -p "$fakebin_rebuild" || { echo "FATAL: mkdir fakebin_rebuild failed" >&2; exit 1; }
cat > "$fakebin_rebuild/cargo" <<'CARGOEOF'
#!/usr/bin/env bash
set -euo pipefail
target="$5"
wire_mtime="$(python3 -c 'import os; print(os.stat("src/protocol/wire.rs").st_mtime_ns)')"
if [ -n "${TEST_REAL_CARGO:-}" ]; then
  val="$(HOME="$TEST_REAL_HOME" RUSTUP_TOOLCHAIN= "$TEST_REAL_CARGO" run --offline --quiet --manifest-path sdk/Cargo.toml)"
else
  val="NO_CARGO"
fi
printf '%s|%s|%s\n' "$target" "$wire_mtime" "$val" >> "$TEST_REBUILD_LOG"
if [ "$target" = "d_wire_two" ]; then
  touch "$TEST_REBUILD_STAMP"
  stamp_mtime="$(python3 -c 'import os, sys; print(os.stat(sys.argv[1]).st_mtime_ns)' "$TEST_REBUILD_STAMP")"
  printf 'STAMP|%s\n' "$stamp_mtime" >> "$TEST_REBUILD_LOG"
fi
echo "DIFFERENTIAL simulated"
exit 1
CARGOEOF
chmod +x "$fakebin_rebuild/cargo"

stderr_rebuild="$WORK/stderr_rebuild.txt"
stdout_rebuild="$WORK/stdout_rebuild.txt"
(
  cd "$repo_rebuild" &&
  TEST_REAL_HOME="$HOME" HOME="$fakehome" PATH="$fakebin_rebuild:$PATH" \
    TEST_REAL_CARGO="$REAL_CARGO" \
    TEST_REBUILD_LOG="$rebuild_log" \
    TEST_REBUILD_STAMP="$rebuild_stamp" \
    bash stress/harness/teeth.sh "d_wire_two r_httpsig_input" >"$stdout_rebuild" 2>"$stderr_rebuild"
)
rc_rebuild=$?
row1_line="$(grep '^d_wire_two|' "$rebuild_log" || true)"
stamp_line="$(grep '^STAMP|' "$rebuild_log" || true)"
row2_line="$(grep '^r_httpsig_input|' "$rebuild_log" || true)"
row1_mtime="$(printf '%s' "$row1_line" | cut -d'|' -f2)"
stamp_mtime="$(printf '%s' "$stamp_line" | cut -d'|' -f2)"
row2_mtime="$(printf '%s' "$row2_line" | cut -d'|' -f2)"
row1_val="$(printf '%s' "$row1_line" | cut -d'|' -f3)"
row2_val="$(printf '%s' "$row2_line" | cut -d'|' -f3)"
if [ "$rc_rebuild" -eq 0 ] \
  && [ -n "$row1_mtime" ] && [ -n "$stamp_mtime" ] && [ -n "$row2_mtime" ] \
  && [ "$row2_mtime" -gt "$row1_mtime" ] \
  && [ "$row2_mtime" -gt "$stamp_mtime" ] \
  && [ "$row1_val" = "CORE=256 SDK=clean" ] \
  && [ "$row2_val" = "CORE=1 SDK=mutated" ]; then
  ok "cross-crate rebuild: restored file mtime advances and Cargo recompiles core=1 for row 2"
else
  fail "cross-crate rebuild" "rc=$rc_rebuild log=$(cat "$rebuild_log" 2>/dev/null) stderr=$(cat "$stderr_rebuild")"
fi

# Staged deletion of a committed corpus seed must still enumerate the pinned HEAD seed (seeds=1).
repo_corpus="$WORK/repo_corpus_pinned"
make_fixture_repo "$repo_corpus"
mkdir -p "$repo_corpus/stress/fuzz/corpus/d_wire_two" || { echo "FATAL: mkdir corpus failed" >&2; exit 1; }
printf 'seed-bytes\n' > "$repo_corpus/stress/fuzz/corpus/d_wire_two/seed1"
(
  set -euo pipefail
  cd "$repo_corpus"
  git add stress/fuzz/corpus/d_wire_two/seed1
  git commit -q -m "add committed corpus seed"
  # Stage deletion of the committed seed in the index (outside src/sdk/layr0).
  git rm -q --cached stress/fuzz/corpus/d_wire_two/seed1
) || { echo "FATAL: corpus fixture setup failed" >&2; exit 1; }

fakebin_corpus="$WORK/fakebin_corpus"
corpus_seen="$WORK/corpus_seen.txt"
mkdir -p "$fakebin_corpus" || { echo "FATAL: mkdir fakebin_corpus failed" >&2; exit 1; }
cat > "$fakebin_corpus/cargo" <<'CARGOEOF'
#!/usr/bin/env bash
set -euo pipefail
cdir="$6"
ls -1 "$cdir" > "$TEST_CORPUS_SEEN"
echo "DIFFERENTIAL simulated"
exit 1
CARGOEOF
chmod +x "$fakebin_corpus/cargo"

stdout_corpus="$WORK/stdout_corpus.txt"
stderr_corpus="$WORK/stderr_corpus.txt"
(
  cd "$repo_corpus" &&
  HOME="$fakehome" PATH="$fakebin_corpus:$PATH" TEST_CORPUS_SEEN="$corpus_seen" \
    bash stress/harness/teeth.sh "d_wire_two" >"$stdout_corpus" 2>"$stderr_corpus"
)
rc_corpus=$?
if [ "$rc_corpus" -eq 0 ] \
  && grep -q "seeds=1" "$stdout_corpus" \
  && grep -qx "seed1" "$corpus_seen"; then
  ok "pinned HEAD corpus: staged deletion still enumerates committed HEAD seed (seeds=1)"
else
  fail "pinned HEAD corpus" "rc=$rc_corpus stdout=$(cat "$stdout_corpus") seen=$(cat "$corpus_seen" 2>/dev/null) stderr=$(cat "$stderr_corpus")"
fi

# Pre-existing assume-unchanged edits in all three trees must also survive untouched.
repo_assume="$WORK/repo_assume_unchanged"
make_fixture_repo "$repo_assume"
git -C "$repo_assume" update-index --assume-unchanged src/lib.rs sdk/src/lib.rs layr0/src/lib.rs || {
  echo "FATAL: assume-unchanged failed" >&2
  exit 1
}
printf '// ASSUME_SRC\n'   >> "$repo_assume/src/lib.rs"
printf '// ASSUME_SDK\n'   >> "$repo_assume/sdk/src/lib.rs"
printf '// ASSUME_LAYR0\n' >> "$repo_assume/layr0/src/lib.rs"
stderr_assume="$WORK/stderr_assume.txt"
( cd "$repo_assume" && bash stress/harness/teeth.sh "nonexistent_target_for_guard_test" >/dev/null 2>"$stderr_assume" )
rc_assume=$?
if [ "$rc_assume" -eq 0 ] \
  && grep -q "ASSUME_SRC" "$repo_assume/src/lib.rs" \
  && grep -q "ASSUME_SDK" "$repo_assume/sdk/src/lib.rs" \
  && grep -q "ASSUME_LAYR0" "$repo_assume/layr0/src/lib.rs"; then
  ok "assume-unchanged edits: preserved across all three trees"
else
  fail "assume-unchanged edits" "rc=$rc_assume stderr=$(cat "$stderr_assume")"
fi

# Committed symlinked parent directory under src/ must be refused and outside files untouched.
repo_sym="$WORK/repo_symlink"
outside_dir="$WORK/outside_target"
mkdir -p "$outside_dir" || { echo "FATAL: mkdir outside_dir failed" >&2; exit 1; }
printf 'fn wire() { let reserved = u16::from_be_bytes([0, 0]); }\n' > "$outside_dir/wire.rs"
make_fixture_repo "$repo_sym"
rm -rf "$repo_sym/src/protocol"
ln -s "$outside_dir" "$repo_sym/src/protocol"
(
  set -euo pipefail
  cd "$repo_sym"
  git add -A
  git commit -q -m "add symlinked parent"
) || { echo "FATAL: symlink fixture commit failed" >&2; exit 1; }
stderr_sym="$WORK/stderr_sym.txt"
( cd "$repo_sym" && bash stress/harness/teeth.sh "d_wire_two" >/dev/null 2>"$stderr_sym" )
rc_sym=$?
if [ "$rc_sym" -ne 0 ] && grep -q "from_be_bytes" "$outside_dir/wire.rs"; then
  ok "committed symlinked parent: refused and outside file untouched (rc=$rc_sym)"
else
  fail "committed symlinked parent" "rc=$rc_sym stderr=$(cat "$stderr_sym")"
fi

# Embedded parent-isolation check: invoke THIS script in a guarded subshell with inherited
# GIT_DIR / GIT_WORK_TREE / GIT_INDEX_FILE pointing at a separate dirty parent repo.
# If the env-clearing code at the top of this script is removed or broken, this check fails.
if [ "${TEETH_GUARD_SUBTEST:-0}" != "1" ]; then
  parent_repo="$WORK/parent_repo"
  make_fixture_repo "$parent_repo"
  (
    set -euo pipefail
    cd "$parent_repo"
    git config user.name "Caller Identity"
    git config user.email "caller@example.invalid"
    printf 'staged content\n' > staged.txt
    git add staged.txt
    printf 'caller dirty readme\n' >> README.md
  ) || { echo "FATAL: parent repo fixture setup failed" >&2; exit 1; }

  parent_head_before="$(git -C "$parent_repo" rev-parse HEAD)" || { echo "FATAL: parent rev-parse failed" >&2; exit 1; }
  parent_name_before="$(git -C "$parent_repo" config user.name)" || { echo "FATAL: parent config failed" >&2; exit 1; }
  parent_status_before="$(git -C "$parent_repo" status --porcelain)" || { echo "FATAL: parent status failed" >&2; exit 1; }
  parent_readme_before="$(shasum "$parent_repo/README.md" | awk '{print $1}')"

  sub_out="$WORK/subtest_out.txt"
  (
    export TEETH_GUARD_SUBTEST=1
    export GIT_DIR="$parent_repo/.git"
    export GIT_WORK_TREE="$parent_repo"
    export GIT_INDEX_FILE="$parent_repo/.git/index"
    bash "$HERE/test_teeth_dirty_guard.sh" >"$sub_out" 2>&1
  )
  rc_sub=$?

  parent_head_after="$(git -C "$parent_repo" rev-parse HEAD)" || { echo "FATAL: parent rev-parse after failed" >&2; exit 1; }
  parent_name_after="$(git -C "$parent_repo" config user.name)" || { echo "FATAL: parent config after failed" >&2; exit 1; }
  parent_status_after="$(git -C "$parent_repo" status --porcelain)" || { echo "FATAL: parent status after failed" >&2; exit 1; }
  parent_readme_after="$(shasum "$parent_repo/README.md" | awk '{print $1}')"

  if [ "$rc_sub" -eq 0 ] \
    && [ "$parent_head_before" = "$parent_head_after" ] \
    && [ "$parent_name_before" = "$parent_name_after" ] \
    && [ "$parent_status_before" = "$parent_status_after" ] \
    && [ "$parent_readme_before" = "$parent_readme_after" ]; then
    ok "embedded parent isolation: full script under GIT_DIR/GIT_WORK_TREE/GIT_INDEX_FILE left parent untouched"
  else
    fail "embedded parent isolation" "rc=$rc_sub head=($parent_head_before vs $parent_head_after) name=($parent_name_before vs $parent_name_after) out=$(tail -n 10 "$sub_out")"
  fi
fi

echo "---"
echo "teeth dirty-tree guard: ${PASS} passed, ${FAIL} failed"
[ "$FAIL" -eq 0 ]

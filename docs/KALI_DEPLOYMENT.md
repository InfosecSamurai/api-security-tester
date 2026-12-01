# Kali deployment of the verified source

These are deployment instructions, not a record of a completed Kali deployment. The original Kali installation and backups were not touched during development. Python 3.14.7 and package installation must still be validated there. Transfer source/commits only; never transfer `.venv`, `venv`, caches or installed dependencies.

## Prepare the local transfer bundle on Ubuntu

The delivered bundle is `release-artifacts/api-security-tester-v1.1.bundle` in the development workspace. To recreate it after the verified local commit:

```bash
cd /mnt/c/01_Projects/API-Security-Tester/workspace
mkdir -p release-artifacts
git status --short
git log -1 --oneline
git bundle create release-artifacts/api-security-tester-v1.1.bundle \
  95c6c0c..development/v1.1
git bundle verify release-artifacts/api-security-tester-v1.1.bundle
sha256sum release-artifacts/api-security-tester-v1.1.bundle
```

This writes a local bundle, performs no remote push, and leaves the preserved Kali repository untouched. `/mnt/c/...` is accessible from both WSL distributions; no network copy is needed.

## Stage a separate source checkout on Kali

Open a **Kali WSL2** terminal. Enter the real path to the preserved repository at the prompt. Commands stop rather than overwrite a dirty checkout, an existing release branch or an existing staging directory. The bundle requires baseline commit `95c6c0c` in the destination history. A divergent original branch needs review before integration; do not reset it or discard changes.

```bash
set -e
read -r -p 'Absolute path to the original Kali repository: ' KALI_REPO
cd "$KALI_REPO"
KALI_REPO="$(pwd -P)"
BUNDLE=/mnt/c/01_Projects/API-Security-Tester/workspace/release-artifacts/api-security-tester-v1.1.bundle
KALI_STAGE="$HOME/api-security-tester-v1.1-acceptance"

test -z "$(git status --porcelain)"
git cat-file -e '95c6c0c^{commit}'
git bundle verify "$BUNDLE"
sha256sum "$BUNDLE"
git show-ref --verify --quiet refs/heads/release/v1.1-verified && exit 1
test ! -e "$KALI_STAGE"
git fetch "$BUNDLE" \
  refs/heads/development/v1.1:refs/heads/release/v1.1-verified
git worktree add "$KALI_STAGE" release/v1.1-verified
cd "$KALI_STAGE"
git log -1 --oneline
```

Compare the bundle checksum and commit with the delivered values. This adds a local Git branch and worktree; the original working-tree source files and installed environment remain unchanged.

## Validate using a fresh Kali environment

In that same Kali terminal:

```bash
python3 --version
python3 -c 'import sys; assert sys.version_info[:3] == (3, 14, 7), sys.version'
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
mkdir -p reports
python -m pip freeze > reports/kali-dependencies.txt
python -m pytest src/python/tests -q --junitxml=reports/kali-tests.xml
python src/python/main.py --help
```

A missing venv module requires Kali's venv support for the selected interpreter. Install that using Kali's package manager if needed; never install Python application dependencies globally. If dependency installation or tests fail under 3.14.7, stop and retain the staged checkout for diagnosis. Do not promote it.

Run the lab in a second Kali terminal (replace the path only if you chose a different staging directory):

```bash
cd "$HOME/api-security-tester-v1.1-acceptance"
source .venv/bin/activate
python lab/mock_api.py
```

Back in the first terminal:

```bash
if python src/python/main.py \
  --target http://127.0.0.1:8080 \
  --config lab/false_positive_test.yaml \
  --output reports; then
  SCAN_EXIT=0
else
  SCAN_EXIT=$?
fi
printf 'Scanner exit code: %s\n' "$SCAN_EXIT"
test "$SCAN_EXIT" -eq 2
```

Confirm the JSON and Markdown reports show zero confirmed findings, zero potential findings, two inconclusive checks and zero execution errors. The full test suite also validates clean exit 0, finding exit 1, failure exit 2, refused connections, scope enforcement and redirect boundaries. Stop the lab with Ctrl+C.

## Promote into the original Kali repository after validation

Only after the staged tests and lab pass, return to the first terminal. This requires a clean original branch whose history can fast-forward to the verified release. It does not delete backups or overwrite the old environment.

```bash
deactivate
cd "$KALI_REPO"
test -z "$(git status --porcelain)"
git merge-base --is-ancestor HEAD release/v1.1-verified
git merge --ff-only release/v1.1-verified

KALI_VENV="$HOME/.venvs/api-security-tester-v1.1"
test ! -e "$KALI_VENV"
python3 -m venv "$KALI_VENV"
source "$KALI_VENV/bin/activate"
python -m pip install -r requirements.txt
python -m pytest src/python/tests -q
```

Install and launch on later Kali sessions:

```bash
read -r -p 'Absolute path to the original Kali repository: ' KALI_REPO
cd "$KALI_REPO"
source "$HOME/.venvs/api-security-tester-v1.1/bin/activate"
python src/python/main.py \
  --target http://127.0.0.1:8080 \
  --config lab/false_positive_test.yaml \
  --output reports
```

The launch example requires the localhost lab to be running and intentionally returns 2. For an authorized deployment target, use its explicitly configured endpoint file and review all inconclusive results. Keep the preserved backups, original environment and staged checkout until deployment acceptance is complete. No remote push is needed.

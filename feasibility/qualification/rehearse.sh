#!/bin/bash
# Local only. Run from a trusted clean checkout with the original private tools.
set -euo pipefail
umask 077
: "${TOOLS:?private bootstrap root}" "${LOCK:?offline dependency lock}" "${REVISION:?frozen fixture commit}"
[[ $TOOLS = /* && $LOCK = /* && $(git rev-parse HEAD) = "$REVISION" ]]
[[ -z $(git status --porcelain --untracked-files=all) ]]
sha256sum -c - <<EOF
358439cdcbcdf397b0e18b3fbd721932bcc2cd98c2d18a902a64bf4b604cd654  $TOOLS/upstream/rattle/build/rattle
37c6c243a5a0d2cb6a16a74012c108c47ae9eb5c0455251881e66e7f393a4ce1  $TOOLS/bin/bazel
d27c0baad0207070a6e24a86d7eca7ea514d02cc7938c37bd2981ca037b10665  $LOCK
EOF
lab=$(mktemp -d "$TOOLS/local-m10.XXXXXXXX")
echo "$lab"
rustbin=$(dirname "$(rustup which rustc)")
for i in 1 2; do
    work=$lab/run$i
    scratch=$lab/tmp$i
    mkdir "$scratch"
    python3 -B feasibility/rattle/emit.py "$TOOLS/upstream" "$work"
    cp "$LOCK" "$work/external/MODULE.bazel.lock"
    timeout 3600 bwrap --unshare-net --die-with-parent --ro-bind / / --dev /dev --proc /proc \
        --bind "$scratch" "$scratch" --bind "$work" "$work" \
        --bind "$TOOLS/home" "$TOOLS/home" --bind "$TOOLS/bazelisk" "$TOOLS/bazelisk" \
        --clearenv --setenv PATH "$TOOLS/bin:$rustbin:/usr/bin:/bin" --setenv HOME "$TOOLS/home" \
        --setenv BAZELISK_HOME "$TOOLS/bazelisk" --setenv TMPDIR "$scratch" --setenv USER "$(id -un)" \
        --setenv GIT_OPTIONAL_LOCKS 0 --setenv RAYON_NUM_THREADS 2 -- \
        python3 -B feasibility/rattle/demo.py demo --unit all --controls --tree "$TOOLS/upstream" --work "$work"
done
python3 -B feasibility/qualification/reproduce.py "$lab/run1" "$lab/run2" "$lab/retired"

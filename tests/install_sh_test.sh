#!/bin/sh
# Offline synthetic installer contract. Only disposable paths are used.
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
mkdir "$D/bin" "$D/home" "$D/archive"
case "$(uname -s):$(uname -m)" in
    Darwin:arm64|Darwin:aarch64) TARGET=aarch64-apple-darwin;;
    Darwin:x86_64|Darwin:amd64) TARGET=x86_64-apple-darwin;;
    Linux:x86_64|Linux:amd64) TARGET=x86_64-unknown-linux-gnu;;
    *) echo "unsupported fixture host" >&2; exit 1;;
esac
A="portctl-v0.0.0-test-$TARGET.tar.gz"
cat > "$D/bin/curl" <<'SH'
#!/bin/sh
url= out=
while [ "$#" -gt 0 ]; do
    case "$1" in -o) shift;out="$1";; https://*) url="$1";; esac
    shift
done
[ -n "$url" ] && [ -n "$out" ] || exit 99
cp "$FIXTURE/${url##*/}" "$out"
SH
chmod +x "$D/bin/curl"
# No elevated command is allowed in this test.
printf '#!/bin/sh\necho "unexpected sudo" >&2\nexit 98\n' > "$D/bin/sudo"
chmod +x "$D/bin/sudo"
printf '#!/bin/sh\necho old-good\n' > "$D/old"
chmod 755 "$D/old"

archive() {
    mode=$1
    case "$mode" in
        bad) printf '#!/bin/sh\necho synthetic-incompatible >&2\nexit 42\n' ;;
        good) printf '#!/bin/sh\necho portctl-synthetic-version\n' ;;
        postfail) printf '#!/bin/sh\ncase "$0" in */target/portctl) echo synthetic-final-failure >&2;exit 42;; esac\necho portctl-synthetic-version\n' ;;
    esac > "$D/archive/portctl"
    chmod 755 "$D/archive/portctl"
    tar -czf "$D/$A" -C "$D/archive" portctl
    (cd "$D"; if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$A"; else sha256sum "$A"; fi) > "$D/$A.sha256"
}
invoke() {
    rc=0
    HOME="$D/home" PORTCTL_INSTALL_DIR="$D/target" PORTCTL_VERSION=v0.0.0-test FIXTURE="$D" PATH="$D/bin:/usr/bin:/bin" /bin/sh "$script" > "$D/log" 2>&1 || rc=$?
}
fail_check() {
    [ "$rc" -ne 0 ]
    ! grep -q 'successfully installed' "$D/log"
}
clean_check() {
    [ -z "$(find "$D/target" -name '.portctl-install.*' -print)" ]
}
cmp "$ROOT/install.sh" "$ROOT/website/public/install.sh"
for script in "$ROOT/install.sh" "$ROOT/website/public/install.sh"; do
    /bin/sh -n "$script"
    mkdir -p "$D/target"
    cp -p "$D/old" "$D/target/portctl"
    archive bad; invoke; fail_check; cmp "$D/old" "$D/target/portctl"; clean_check
    archive postfail; invoke; fail_check; cmp "$D/old" "$D/target/portctl"; clean_check
    archive good; invoke
    [ "$rc" -eq 0 ]; grep -q 'successfully installed' "$D/log"; "$D/target/portctl" --version | grep -q portctl-synthetic-version; clean_check
    rm "$D/target/portctl"
    archive bad; invoke; fail_check; [ ! -e "$D/target/portctl" ]; clean_check
    archive postfail; invoke; fail_check; [ ! -e "$D/target/portctl" ]; clean_check
    archive good; invoke; [ "$rc" -eq 0 ]; [ -x "$D/target/portctl" ]; clean_check
    cp -p "$D/old" "$D/target/portctl"
    printf 'invalid checksum\n' > "$D/$A.sha256"
    invoke; fail_check; cmp "$D/old" "$D/target/portctl"; clean_check
    echo "PASS: $script — seven offline cases"
done

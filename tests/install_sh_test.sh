#!/bin/sh
# Offline synthetic installer contract. Only disposable paths are used.
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
D=$(mktemp -d)
cleanup() {
    chmod 700 "$D/locked" 2>/dev/null || true
    chmod -R u+rwx "$D" 2>/dev/null || true
    rm -rf "$D"
}
trap cleanup EXIT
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
# No elevated command is allowed unless SUDO_ALLOW_MKDIR=1 (mkdir only).
cat > "$D/bin/sudo" <<'SH'
#!/bin/sh
if [ -n "${SUDO_LOG:-}" ]; then
    printf '%s\n' "$*" >> "$SUDO_LOG"
fi
if [ "${SUDO_ALLOW_MKDIR:-0}" = "1" ] && [ "${1:-}" = "mkdir" ]; then
    exec "$@"
fi
echo "unexpected sudo: $*" >&2
exit 98
SH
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
    if [ "$(id -u)" -ne 0 ]; then
        rm -rf "$D/locked"
        mkdir -p "$D/locked"
        cp -p "$D/old" "$D/locked/portctl"
        : > "$D/sudo.log"
        archive good
        chmod 000 "$D/locked"
        rc=0
        HOME="$D/home" PORTCTL_INSTALL_DIR="$D/locked" PORTCTL_VERSION=v0.0.0-test FIXTURE="$D" \
            SUDO_ALLOW_MKDIR=1 SUDO_LOG="$D/sudo.log" PATH="$D/bin:/usr/bin:/bin" \
            /bin/sh "$script" > "$D/log" 2>&1 || rc=$?
        chmod 700 "$D/locked"
        fail_check
        grep -q 'not searchable' "$D/log"
        ! grep -q 'unexpected sudo' "$D/log"
        [ "$(cat "$D/sudo.log")" = "mkdir -p $D/locked" ]
        cmp "$D/old" "$D/locked/portctl"
        [ "$(ls -A "$D/locked")" = "portctl" ]
        rm -rf "$D/locked"
        echo "PASS: $script — eight offline cases"
    else
        echo "PASS: $script — seven offline cases (nonsearchable dir case skipped as root)"
    fi
done

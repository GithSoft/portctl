#!/bin/sh
# portctl universal standalone installer
# https://github.com/GithSoft/portctl
# https://portctl.pages.dev
#
# Usage:
#   curl -fsSL https://portctl.pages.dev/install.sh | sh
#   or:
#   curl -fsSL https://raw.githubusercontent.com/GithSoft/portctl/main/install.sh | sh
#
set -e

# Colors for terminal output
RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
BOLD='\033[1m'
NC='\033[0m' # No Color

log_info() {
    printf "${BLUE}==>${NC} ${BOLD}%s${NC}\n" "$1"
}

log_success() {
    printf "${GREEN}==>${NC} ${BOLD}%s${NC}\n" "$1"
}

log_error() {
    printf "${RED}Error:${NC} %s\n" "$1" >&2
}

main() {
    REPO="GithSoft/portctl"

    # 1. Detect OS & Architecture
    OS="$(uname -s)"
    ARCH="$(uname -m)"

    case "$OS" in
        Darwin)
            case "$ARCH" in
                arm64|aarch64)
                    TARGET="aarch64-apple-darwin"
                    ;;
                x86_64|amd64)
                    TARGET="x86_64-apple-darwin"
                    ;;
                *)
                    log_error "Unsupported macOS architecture: $ARCH"
                    exit 1
                    ;;
            esac
            ;;
        Linux)
            case "$ARCH" in
                x86_64|amd64)
                    TARGET="x86_64-unknown-linux-gnu"
                    ;;
                *)
                    log_error "Unsupported Linux architecture: $ARCH (currently only x86_64 is pre-built)"
                    exit 1
                    ;;
            esac
            ;;
        *)
            log_error "Unsupported operating system: $OS. On Windows, please use PowerShell: irm https://portctl.pages.dev/install.ps1 | iex"
            exit 1
            ;;
    esac

    # 2. Determine Version to Install
    if [ -n "$PORTCTL_VERSION" ]; then
        TAG="$PORTCTL_VERSION"
        case "$TAG" in
            v*) ;;
            *) TAG="v$TAG" ;;
        esac
    else
        log_info "Querying latest release from GitHub..."
        if command -v curl >/dev/null 2>&1; then
            TAG=$(curl -sSL "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null | grep '"tag_name":' | head -n 1 | sed -E 's/.*"([^"]+)".*/\1/')
        elif command -v wget >/dev/null 2>&1; then
            TAG=$(wget -qO- "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null | grep '"tag_name":' | head -n 1 | sed -E 's/.*"([^"]+)".*/\1/')
        fi

        if [ -z "$TAG" ]; then
            TAG="v2.4.0"
        fi
    fi

    ARCHIVE_NAME="portctl-${TAG}-${TARGET}.tar.gz"
    DOWNLOAD_URL="https://github.com/${REPO}/releases/download/${TAG}/${ARCHIVE_NAME}"
    CHECKSUM_URL="${DOWNLOAD_URL}.sha256"

    log_info "Installing portctl ${TAG} for ${TARGET}..."

    # 3. Download & Unpack in temporary directory
    TMP_DIR=$(mktemp -d 2>/dev/null || mktemp -d -t 'portctl-install')
    if [ -z "$TMP_DIR" ] || [ ! -d "$TMP_DIR" ]; then
        log_error "Failed to create temporary directory."
        exit 1
    fi

    STAGE_DIR=""
    INSTALL_PENDING=0
    HAD_PREVIOUS=0
    ELEVATED=0

    install_cmd() {
        if [ "$ELEVATED" -eq 1 ]; then
            sudo "$@"
        else
            "$@"
        fi
    }

    rollback_install() {
        if [ "$INSTALL_PENDING" -eq 1 ]; then
            if [ "$HAD_PREVIOUS" -eq 1 ]; then
                install_cmd mv -f "$STAGE_DIR/previous" "$DEST" || return 1
            else
                install_cmd rm -f "$DEST" || return 1
            fi
            INSTALL_PENDING=0
        fi
    }

    cleanup() {
        if [ "$INSTALL_PENDING" -eq 1 ] && ! rollback_install; then
            log_error "Rollback failed. Previous binary (if any) retained in $STAGE_DIR."
            STAGE_DIR=""
        fi
        if [ -n "$STAGE_DIR" ]; then
            install_cmd rm -f "$STAGE_DIR/portctl" "$STAGE_DIR/previous" || true
            install_cmd rmdir "$STAGE_DIR" || true
        fi
        if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
            rm -rf "$TMP_DIR"
        fi
    }
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    case "$PORTCTL_INSTALL_DIR" in
        ""|/*) ;;
        *) PORTCTL_INSTALL_DIR="${PWD%/}/$PORTCTL_INSTALL_DIR" ;;
    esac

    cd "$TMP_DIR"

    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$DOWNLOAD_URL" -o "$ARCHIVE_NAME"
        if ! curl -fsSL "$CHECKSUM_URL" -o "${ARCHIVE_NAME}.sha256"; then
            log_error "Failed to download SHA256 checksum from $CHECKSUM_URL."
            exit 1
        fi
    elif command -v wget >/dev/null 2>&1; then
        wget -q "$DOWNLOAD_URL" -O "$ARCHIVE_NAME"
        if ! wget -q "$CHECKSUM_URL" -O "${ARCHIVE_NAME}.sha256"; then
            log_error "Failed to download SHA256 checksum from $CHECKSUM_URL."
            exit 1
        fi
    else
        log_error "Neither curl nor wget found in PATH."
        exit 1
    fi

    # 4. Checksum verification (fail closed if missing, unreadable, or invalid)
    if [ ! -s "${ARCHIVE_NAME}.sha256" ]; then
        log_error "SHA256 checksum file is missing or empty."
        exit 1
    fi

    CHECKSUM_LINE=$(tr -d '\r' < "${ARCHIVE_NAME}.sha256" | awk 'NF { print; exit }')
    EXPECTED_HASH=$(printf '%s\n' "$CHECKSUM_LINE" | awk '{ print $1 }' | tr '[:upper:]' '[:lower:]')
    EXPECTED_FILE=$(printf '%s\n' "$CHECKSUM_LINE" | awk '{ print $2 }' | sed 's/^\*//; s#^\./##')

    if ! printf '%s\n' "$EXPECTED_HASH" | grep -Eq '^[0-9a-f]{64}$'; then
        log_error "Invalid SHA256 checksum format in ${ARCHIVE_NAME}.sha256."
        exit 1
    fi

    if [ -n "$EXPECTED_FILE" ] && [ "$EXPECTED_FILE" != "$ARCHIVE_NAME" ]; then
        log_error "SHA256 checksum file target mismatch: expected ${ARCHIVE_NAME}, found ${EXPECTED_FILE}."
        exit 1
    fi

    log_info "Verifying SHA256 checksum..."
    if command -v sha256sum >/dev/null 2>&1; then
        ACTUAL_HASH=$(sha256sum "$ARCHIVE_NAME" | awk '{ print $1 }' | tr '[:upper:]' '[:lower:]')
    elif command -v shasum >/dev/null 2>&1; then
        ACTUAL_HASH=$(shasum -a 256 "$ARCHIVE_NAME" | awk '{ print $1 }' | tr '[:upper:]' '[:lower:]')
    else
        log_error "Cannot verify SHA256 checksum: neither sha256sum nor shasum found in PATH."
        exit 1
    fi

    if ! printf '%s\n' "$ACTUAL_HASH" | grep -Eq '^[0-9a-f]{64}$' || [ "$EXPECTED_HASH" != "$ACTUAL_HASH" ]; then
        log_error "SHA256 checksum verification failed! Download may be corrupted or compromised."
        exit 1
    fi

    log_success "Checksum verified."

    tar -xzf "$ARCHIVE_NAME"

    if [ ! -f "portctl" ]; then
        log_error "Archive did not contain portctl binary."
        exit 1
    fi

    chmod +x portctl
    # Verify the extracted executable as the invoking user before touching the install path.
    if ! VERSION_OUTPUT=$(./portctl --version 2>&1); then
        log_error "Downloaded portctl cannot run: $VERSION_OUTPUT"
        exit 1
    fi

    # 5. Determine Target Directory
    if [ -n "$PORTCTL_INSTALL_DIR" ]; then
        INSTALL_DIR="$PORTCTL_INSTALL_DIR"
    elif [ -w "/usr/local/bin" ]; then
        INSTALL_DIR="/usr/local/bin"
    elif [ -d "$HOME/.local/bin" ] && echo "$PATH" | grep -q "$HOME/.local/bin"; then
        INSTALL_DIR="$HOME/.local/bin"
    elif [ -d "$HOME/.cargo/bin" ] && echo "$PATH" | grep -q "$HOME/.cargo/bin"; then
        INSTALL_DIR="$HOME/.cargo/bin"
    else
        INSTALL_DIR="/usr/local/bin"
    fi

    # 6. Stage binary beside the target, retain previous file for rollback.
    if [ ! -w "$INSTALL_DIR" ]; then
        log_info "Elevated permissions required to install to $INSTALL_DIR:"
        if command -v sudo >/dev/null 2>&1; then
            ELEVATED=1
        else
            log_error "Cannot write to $INSTALL_DIR and sudo is not available. Set PORTCTL_INSTALL_DIR to a writable directory."
            exit 1
        fi
    fi
    install_cmd mkdir -p "$INSTALL_DIR"
    if [ ! -d "$INSTALL_DIR" ] || [ ! -x "$INSTALL_DIR" ]; then
        log_error "Install directory is not searchable by the current user: $INSTALL_DIR"
        exit 1
    fi
    DEST="$INSTALL_DIR/portctl"
    if [ -e "$DEST" ] || [ -L "$DEST" ]; then
        if [ ! -f "$DEST" ]; then
            log_error "Install target is not a regular binary: $DEST"
            exit 1
        fi
        HAD_PREVIOUS=1
    fi
    STAGE_DIR=$(install_cmd mktemp -d "$INSTALL_DIR/.portctl-install.XXXXXX")
    install_cmd chmod 755 "$STAGE_DIR"
    install_cmd cp portctl "$STAGE_DIR/portctl"
    install_cmd chmod 755 "$STAGE_DIR/portctl"
    if [ "$HAD_PREVIOUS" -eq 1 ]; then
        install_cmd cp -pP "$DEST" "$STAGE_DIR/previous"
    fi
    INSTALL_PENDING=1
    install_cmd mv -f "$STAGE_DIR/portctl" "$DEST"

    # 7. Verify the actual installed path as the invoking user (never sudo).
    if [ ! -x "$DEST" ]; then
        log_error "Installed portctl is not executable: $DEST"
        exit 1
    fi
    if ! VERSION_OUTPUT=$("$DEST" --version 2>&1); then
        log_error "Installed portctl cannot run: $VERSION_OUTPUT"
        exit 1
    fi
    INSTALL_PENDING=0
    log_success "portctl successfully installed to $DEST ($VERSION_OUTPUT)!"

    # Check if INSTALL_DIR is in PATH
    case ":$PATH:" in
        *":$INSTALL_DIR:"*) ;;
        *)
            printf "${BLUE}Notice:${NC} %s is not in your \$PATH. You may need to add it:\n" "$INSTALL_DIR"
            printf "  export PATH=\"%s:\$PATH\"\n" "$INSTALL_DIR"
            ;;
    esac
}

main "$@"

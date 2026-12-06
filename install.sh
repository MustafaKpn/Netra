#!/bin/sh
# Network Inspector installer.
#
#   ./install.sh              install for everyone on this computer (asks for your password)
#   ./install.sh --user       install just for you, no password needed
#   ./install.sh --uninstall  remove it (your saved data is kept)
#
# Run it from the project folder. Safe to run again to upgrade.
set -eu
cd "$(dirname "$0")"

say()  { printf '\n==> %s\n' "$1"; }
fail() { printf '\nERROR: %s\n' "$1" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

MODE=${1:-auto}
APP=""

uninstall() {
    say "Removing Network Inspector"
    if have dpkg && dpkg -s network-inspector >/dev/null 2>&1; then
        sudo apt-get remove -y network-inspector
    fi
    if have pipx && pipx list 2>/dev/null | grep -q "network-inspector"; then
        pipx uninstall network-inspector
    fi
    rm -f "$HOME/.local/share/applications/network-inspector.desktop" \
          "$HOME/.local/share/icons/hicolor/scalable/apps/network-inspector.svg"
    echo "Done. Your saved data is still in ~/.local/share/network-inspector"
    echo "Delete that folder too if you want everything gone."
}

install_deb() {
    say "Building the package"
    DEB=$(./packaging/build-deb.sh)
    say "Installing $DEB (you may be asked for your password)"
    # --reinstall: without it apt skips a package whose version number is
    # already installed, even when the files inside it are newer.
    sudo apt-get install -y --reinstall "./$DEB"
    APP=/usr/bin/network-inspector
}

install_user() {
    have python3 || fail "Python 3.10 or newer is required. Install python3 first."
    python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' \
        || fail "Python 3.10 or newer is required (found $(python3 -V))."
    if have pipx; then
        say "Installing with pipx (just for you)"
        # --system-site-packages lets the app use the system's window toolkit
        pipx install --force --system-site-packages .
    else
        say "Installing with pip (just for you)"
        python3 -m pip install --user --upgrade . \
            || fail "pip could not install it. Install pipx (sudo apt install pipx) and run this again."
    fi
    # menu entry and icon
    mkdir -p "$HOME/.local/share/applications" \
             "$HOME/.local/share/icons/hicolor/scalable/apps"
    cp packaging/network-inspector.desktop "$HOME/.local/share/applications/"
    cp src/network_inspector/web/icon.svg \
       "$HOME/.local/share/icons/hicolor/scalable/apps/network-inspector.svg"
    BIN=${PIPX_BIN_DIR:-$HOME/.local/bin}
    APP=$BIN/network-inspector
    case ":$PATH:" in
        *":$BIN:"*) ;;
        *) echo "NOTE: $BIN is not on your PATH yet (logging out and back in usually fixes it)." ;;
    esac
    if [ -x /usr/bin/network-inspector ]; then
        echo "NOTE: a system-wide copy is also installed and may start instead of this one."
        echo "      Remove it with: sudo apt remove network-inspector"
    fi
}

case "$MODE" in
    --uninstall) uninstall; exit 0 ;;
    --user)      install_user ;;
    auto)
        if have apt-get && have dpkg-deb; then install_deb; else install_user; fi ;;
    -h|--help)   sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *)           fail "Unknown option: $MODE (try --help)" ;;
esac

say "Checking your setup"
# Ask the copy we just installed, not whichever one happens to be on the PATH.
if [ -x "${APP:-}" ]; then
    "$APP" --doctor || true
else
    PYTHONPATH=src python3 -m network_inspector --doctor || true
fi

say "Installed. Start it from your applications menu, or run: network-inspector"
echo "No capture permission yet? Try it with sample data first: network-inspector --demo"

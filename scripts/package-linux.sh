#!/usr/bin/env bash
# Builds a release and packs it as dist/hushjar-<version>-linux-<arch>.tar.gz (amd64 or arm64),
# the app with huja, and dist/huja-<version>-linux-<arch>.tar.gz, huja alone
# (no graphics libraries needed, for servers). Both are laid out like a
# prefix so they install with
#   tar -xzf <file> --strip-components=1 -C /usr/local
# or into ~/.local. Pass --no-build to pack an existing target/release build.
set -euo pipefail
cd "$(dirname "$0")/.."
id=io.github.lkarlslund.Hushjar
# The release identity, r<commit count> (scripts/build-number); the release
# workflow sets it, local builds are marked -local.
export HUSHJAR_VERSION="${HUSHJAR_VERSION:-$(scripts/build-number local)}"
version=$HUSHJAR_VERSION
case $(uname -m) in
    x86_64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) arch=$(uname -m) ;;
esac
name=hushjar-$version-linux-$arch

[[ ${1:-} == --no-build ]] || cargo build --release --locked -p hushjar -p hushjar-cli
stage=dist/$name
rm -rf "$stage"
install -Dm0755 target/release/hushjar "$stage/bin/hushjar"
install -Dm0755 target/release/huja "$stage/bin/huja"
install -Dm0644 "packaging/linux/$id.desktop" "$stage/share/applications/$id.desktop"
install -Dm0644 "packaging/linux/$id.svg" "$stage/share/icons/hicolor/scalable/apps/$id.svg"
install -Dm0644 README.md "$stage/share/doc/hushjar/README.md"
install -Dm0644 docs/cli.md "$stage/share/doc/hushjar/cli.md"
tar -C dist -czf "dist/$name.tar.gz" "$name"
rm -rf "$stage"
echo "dist/$name.tar.gz"

cli=huja-$version-linux-$arch
stage=dist/$cli
rm -rf "$stage"
install -Dm0755 target/release/huja "$stage/bin/huja"
install -Dm0644 docs/cli.md "$stage/share/doc/huja/cli.md"
# An example: change ExecStart to the prefix's bin/huja before using it.
install -Dm0644 packaging/systemd/huja.service "$stage/share/doc/huja/huja.service"
tar -C dist -czf "dist/$cli.tar.gz" "$cli"
rm -rf "$stage"
echo "dist/$cli.tar.gz"

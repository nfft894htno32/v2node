#!/bin/sh
set -eu

VERSION_ARG="${1:-}"

if [ "$(id -u)" -ne 0 ]; then
    echo "错误: 请使用 root 用户执行升级脚本" >&2
    exit 1
fi

HOST_ARCH="$(uname -m)"
case "$HOST_ARCH" in
    x86_64|x64|amd64) PKG_ARCH="amd64" ;;
    aarch64|arm64)    PKG_ARCH="arm64" ;;
    *)
        echo "错误: 在线快速升级脚本仅支持 amd64/arm64 (当前: ${HOST_ARCH})，其余架构请使用 v2node update" >&2
        exit 1
        ;;
esac

if [ -z "$VERSION_ARG" ]; then
    PKG_URL="https://github.com/nfft894htno32/v2node/releases/latest/download/v2node_upgrade_linux_${PKG_ARCH}.tar.gz"
else
    VER="v${VERSION_ARG#v}"
    PKG_URL="https://github.com/nfft894htno32/v2node/releases/download/${VER}/v2node_upgrade_linux_${PKG_ARCH}.tar.gz"
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

PKG_FILE="${TMP_DIR}/v2node_upgrade_linux_${PKG_ARCH}.tar.gz"
echo "正在下载 v2node (${PKG_ARCH}) 原子升级包: ${PKG_URL}"
if command -v curl >/dev/null 2>&1; then
    curl -fL --progress-bar "$PKG_URL" -o "$PKG_FILE"
elif command -v wget >/dev/null 2>&1; then
    wget -q --show-progress "$PKG_URL" -O "$PKG_FILE"
else
    echo "错误: 未找到 curl 或 wget" >&2
    exit 1
fi

if [ ! -s "$PKG_FILE" ]; then
    echo "错误: 下载的升级包为空，已中止升级（现网服务未受影响）" >&2
    exit 1
fi

tar -xzf "$PKG_FILE" -C "$TMP_DIR"
if [ ! -f "${TMP_DIR}/upgrade_node.sh" ]; then
    echo "错误: 升级包缺少 upgrade_node.sh" >&2
    exit 1
fi

sh "${TMP_DIR}/upgrade_node.sh"

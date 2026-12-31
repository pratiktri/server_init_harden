# shellcheck shell=bash disable=SC2034
TITLE="Fedora $VERSION"
FAMILY=dnf
PACKAGE_TOOL=dnf
AUTO_UPDATE_PACKAGE=dnf-automatic
IMAGE_PATTERN="Fedora-Cloud-Base-Generic-$VERSION-*.x86_64.qcow2"
PACKAGES_COMMAND='dnf upgrade -y && dnf install -y curl sudo firewalld fail2ban dnf-automatic'

# The name has a build number, so look it up
image_url() {
    local dir=https://dl.fedoraproject.org/pub/fedora/linux/releases/$VERSION/Cloud/x86_64/images file
    file=$(curl -fsSL "$dir/" | grep -oE "Fedora-Cloud-Base-Generic-$VERSION-[0-9.]+\.x86_64\.qcow2" | head -n 1)
    [ -n "$file" ] && echo "$dir/$file"
}

image_checksums_url() {
    local build=${1##*Generic-}
    echo "${1%/*}/Fedora-Cloud-${build%.x86_64.qcow2}-x86_64-CHECKSUM"
}

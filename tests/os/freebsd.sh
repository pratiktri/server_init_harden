# shellcheck shell=bash disable=SC2016,SC2034
TITLE="FreeBSD $VERSION"
FAMILY=freebsd
PACKAGE_TOOL=pkg
AUTO_UPDATE_PACKAGE="" # The script sets up none here
IMAGE_PATTERN="FreeBSD-$VERSION-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2"
PACKAGES_COMMAND='export ASSUME_ALWAYS_YES=yes; pkg update && pkg install -y curl sudo $(pkg rquery -g %n "py3*-fail2ban" | sort -V | tail -n 1)'

image_url() { echo "https://download.freebsd.org/releases/VM-IMAGES/$VERSION-RELEASE/amd64/Latest/FreeBSD-$VERSION-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2.xz"; }
image_checksums_url() { echo "${1%/*}/CHECKSUM.SHA256"; }

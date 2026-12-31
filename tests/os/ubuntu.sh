# shellcheck shell=bash disable=SC2034
TITLE="Ubuntu $VERSION"
FAMILY=apt
PACKAGE_TOOL=apt-get
AUTO_UPDATE_PACKAGE=unattended-upgrades
IMAGE_PATTERN="ubuntu-$VERSION-server-cloudimg-amd64.img"
PACKAGES_COMMAND='export DEBIAN_FRONTEND=noninteractive; apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends python3-systemd curl sudo firewalld fail2ban unattended-upgrades'

image_url() { echo "https://cloud-images.ubuntu.com/releases/$VERSION/release/ubuntu-$VERSION-server-cloudimg-amd64.img"; }
image_checksums_url() { echo "${1%/*}/SHA256SUMS"; }

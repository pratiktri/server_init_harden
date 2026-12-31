# shellcheck shell=bash disable=SC2034
TITLE="Debian $VERSION"
FAMILY=apt
PACKAGE_TOOL=apt-get
AUTO_UPDATE_PACKAGE=unattended-upgrades
IMAGE_PATTERN="debian-$VERSION-genericcloud-amd64*.qcow2"
PACKAGES_COMMAND='export DEBIAN_FRONTEND=noninteractive; apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends python3-systemd curl sudo firewalld fail2ban unattended-upgrades'

image_url() {
    local codename
    case $VERSION in
    12) codename=bookworm ;;
    13) codename=trixie ;;
    14) codename=forky ;;
    *) return 1 ;;
    esac
    echo "https://cloud.debian.org/images/cloud/$codename/latest/debian-$VERSION-genericcloud-amd64.qcow2"
}

image_checksums_url() { echo "${1%/*}/SHA512SUMS"; }

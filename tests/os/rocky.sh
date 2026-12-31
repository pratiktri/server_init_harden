# shellcheck shell=bash disable=SC2034
TITLE="Rocky Linux $VERSION"
FAMILY=dnf
PACKAGE_TOOL=dnf
AUTO_UPDATE_PACKAGE=dnf-automatic
IMAGE_PATTERN="Rocky-$VERSION-GenericCloud-Base*.x86_64.qcow2"
PACKAGES_COMMAND='dnf upgrade -y && dnf install -y epel-release && dnf install -y curl sudo firewalld fail2ban dnf-automatic'

image_url() { echo "https://dl.rockylinux.org/pub/rocky/$VERSION/images/x86_64/Rocky-$VERSION-GenericCloud-Base.latest.x86_64.qcow2"; }
image_checksums_url() { echo "${1%/*}/CHECKSUM"; }

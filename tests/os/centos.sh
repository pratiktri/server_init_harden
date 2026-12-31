# shellcheck shell=bash disable=SC2034
TITLE="CentOS Stream $VERSION"
FAMILY=dnf
PACKAGE_TOOL=dnf
AUTO_UPDATE_PACKAGE=dnf-automatic
IMAGE_PATTERN="CentOS-Stream-GenericCloud-$VERSION-*.x86_64.qcow2"
PACKAGES_COMMAND='dnf upgrade -y && dnf install -y epel-release && dnf install -y curl sudo firewalld fail2ban dnf-automatic'

image_url() { echo "https://cloud.centos.org/centos/$VERSION-stream/x86_64/images/CentOS-Stream-GenericCloud-$VERSION-latest.x86_64.qcow2"; }
image_checksums_url() { echo "${1%/*}/CHECKSUM"; }

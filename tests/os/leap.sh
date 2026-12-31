# shellcheck shell=bash disable=SC2034
TITLE="openSUSE Leap $VERSION"
FAMILY=zypper
PACKAGE_TOOL=zypper
AUTO_UPDATE_PACKAGE=os-update
IMAGE_PATTERN="Leap-$VERSION-Minimal-VM.x86_64*Cloud*.qcow2"
PACKAGES_COMMAND='zypper -n refresh && { zypper -n update; zypper -n install curl sudo firewalld fail2ban; }'

image_url() { echo "https://downloadcontent.opensuse.org/distribution/leap/$VERSION/appliances/Leap-$VERSION-Minimal-VM.x86_64-Cloud.qcow2"; }
image_checksums_url() { echo "$1.sha256"; }

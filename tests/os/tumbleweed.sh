# shellcheck shell=bash disable=SC2034
TITLE="openSUSE Tumbleweed"
FAMILY=zypper
PACKAGE_TOOL=zypper
AUTO_UPDATE_PACKAGE="" # The script sets up none here
IMAGE_PATTERN="openSUSE-Tumbleweed-Minimal-VM.x86_64*Cloud*.qcow2"
PACKAGES_COMMAND='zypper -n refresh && { zypper -n update; zypper -n install curl sudo firewalld fail2ban; }'

image_url() { echo "https://downloadcontent.opensuse.org/tumbleweed/appliances/openSUSE-Tumbleweed-Minimal-VM.x86_64-Cloud.qcow2"; }
image_checksums_url() { echo "$1.sha256"; }

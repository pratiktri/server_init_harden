#!/bin/bash
# Finds or downloads the OS image

# Sets: IMAGE
find_image() {
    # shellcheck disable=SC2086,SC2012 # IMAGE_PATTERN is a glob, and the names are simple
    IMAGE=$(cd "$TEST_DIR" && ls -t $IMAGE_PATTERN 2>/dev/null | head -n 1)
    [ -n "$IMAGE" ] && IMAGE=$TEST_DIR/$IMAGE
}

# $1: Checksum file, $2: Name of the downloaded file
expected_checksum() {
    local lines
    lines=$(grep -v '^#' "$1" | grep -E "[0-9a-f]{64}")
    # A file with one checksum may name the image differently, as openSUSE does
    if [ "$(wc -l <<<"$lines")" -gt 1 ]; then
        lines=$(grep -E "(^|[ *(/])${2//./\\.}(\)|\$)" <<<"$lines")
    fi
    grep -oE '[0-9a-f]{64,128}' <<<"$lines" | head -n 1
}

# $1: true when the user already agreed to the download
download_image() {
    local url sums_url file size answer want got sum_tool
    url=$(image_url) || die "no download link for $TARGET"
    [ -n "$url" ] || die "no download link for $TARGET"
    sums_url=$(image_checksums_url "$url")
    file=${url##*/}
    size=$(curl -fsSIL --max-time 30 "$url" | tr -d '\r' | awk 'tolower($1) == "content-length:" { n = $2 } END { if (n) printf "%d MB", n / 1000000 }')

    echo "No image for $TARGET in $TEST_DIR"
    echo "  From: $url"
    echo "  Size: ${size:-unknown}"
    if [ "$1" != true ]; then
        [ -t 0 ] || die "run again with --download to download it, or put the image there"
        read -r -p "Download it? [y/N] " answer
        [[ $answer == [yY]* ]] || die "no image"
    fi

    curl -fL --retry 3 -o "$TEST_DIR/$file.part" "$url" || die "download failed: $url"
    curl -fsSL -o "$TEST_DIR/$file.sums" "$sums_url" || die "checksum download failed: $sums_url"
    want=$(expected_checksum "$TEST_DIR/$file.sums" "$file")
    rm -f "$TEST_DIR/$file.sums"
    [ ${#want} = 128 ] && sum_tool=sha512sum || sum_tool=sha256sum
    got=$($sum_tool "$TEST_DIR/$file.part" | cut -d' ' -f1)
    if [ -z "$want" ] || [ "$want" != "$got" ]; then
        rm -f "$TEST_DIR/$file.part"
        die "wrong checksum for $file: expected [$want], got [$got]"
    fi
    echo "Checksum is correct"

    if [[ $file == *.xz ]]; then
        xz -dc "$TEST_DIR/$file.part" >"$TEST_DIR/${file%.xz}.part" || die "failed to unpack $file"
        rm -f "$TEST_DIR/$file.part"
        file=${file%.xz}
    fi
    mv "$TEST_DIR/$file.part" "$TEST_DIR/$file"
    find_image || die "the downloaded file $file does not match $IMAGE_PATTERN"
}

#!/bin/bash
# Renders a terminal log to WebP images of 60 lines, by the rules in AGENTS.md

# $1: Log file. The images go next to it
take_screenshots() {
    local base=${1%.log} work page number=1 suffix
    work=$(mktemp -d)
    tr -d '\r' <"$1" | sed 's/\x1b\[[0-9;?]*[A-HJKhlsu]//g; s/\x1b[()][A-Z0-9]//g; s/\x1b\][^\x07]*\x07//g' |
        fold -w 170 | split -l 60 -d - "$work/page"
    for page in "$work"/page??; do
        suffix=""
        [ ! -f "$work/page01" ] || suffix=-$number
        # At font size 13 a character is 7.8 x 15.6 pixels, the zoom makes it 12 x 24
        freeze "$page" --language ansi --window --font.size 13 --font.ligatures=false -o "$work/image.svg" >/dev/null 2>&1 &&
            rsvg-convert -z 1.5384615 -b '#171717' "$work/image.svg" -o "$work/image.png" &&
            python3 "$TESTS_DIR/lib/palette.py" "$work/image.png" &&
            cwebp -quiet -lossless -z 9 -noalpha "$work/image.png" -o "$base$suffix.webp" ||
            echo "WARNING: no screenshot of $1" >&2
        number=$((number + 1))
    done
    rm -r "$work"
}

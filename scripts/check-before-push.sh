#!/usr/bin/env bash
# Looks at the lines about to be pushed for traces of the author's own network and for secrets.
# Usage: scripts/check-before-push.sh [revision-range]   (default: the commits ahead of the upstream branch)
# It reads a local, untracked list of values that must never be published (addresses, subnets and MACs
# of the author's machine) from $HERMES_DENYLIST or ~/.hermes-secrets/denylist.txt.
# Text inside images and PDFs is read with OCR (tesseract and ImageMagick); OCR can miss text,
# so an image it cannot read is listed for a look by eye.
# By default it prints commit hashes and kinds of match, not the matching lines; VERBOSE=1 prints them.
# Merge commits are not inspected (git log -p does not show their diff).
set -u
deny="${HERMES_DENYLIST:-$HOME/.hermes-secrets/denylist.txt}"
default='@{u}..HEAD'
range="${1:-$default}"
log=$(git log -p --no-color --no-ext-diff --format='@@commit %h' "$range" 2>&1) || { echo "cannot read range '$range': $log"; exit 2; }
added=$(printf '%s\n' "$log" | awk '/^@@commit /{c=$2; next} /^\+\+\+ /{next} /^\+/{print c "\t" substr($0,2)}')
fail=0

report() {   # $1 = kind, $2 = matching lines (hash<TAB>line)
  [ -z "$2" ] && return
  echo "FAIL  $1: in commits $(printf '%s\n' "$2" | cut -f1 | sort -u | tr '\n' ' ')"
  [ "${VERBOSE:-0}" = 1 ] && printf '%s\n' "$2" | sed 's/^/        /'
  fail=1
}

if [ -r "$deny" ]; then
  n=0
  while IFS= read -r v; do
    case "$v" in ''|'#'*) continue;; esac
    n=$((n+1))
    report "denylist entry $n" "$(printf '%s\n' "$added" | grep -iF -e "$v")"
  done < "$deny"
else
  echo "WARN  no denylist at $deny: the author's own network is not being checked"
fi

report "MAC address" "$(printf '%s\n' "$added" | grep -iE '([0-9a-f]{2}[:-]){5}[0-9a-f]{2}')"
report "token in a URL" "$(printf '%s\n' "$added" | grep -iE 'token=[0-9a-f]{16,}')"
report "private key" "$(printf '%s\n' "$added" | grep -E 'BEGIN [A-Z ]*PRIVATE KEY')"
report "GitHub token" "$(printf '%s\n' "$added" | grep -E 'ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}')"
report "64-character hex string (the format of a Hermes token)" "$(printf '%s\n' "$added" | grep -iE '(^|[^0-9a-f])[0-9a-f]{64}([^0-9a-f]|$)')"

ips=$(printf '%s\n' "$added" | cut -f2- | grep -oE '(10\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[01])|192\.168)\.[0-9]{1,3}\.[0-9]{1,3}' | grep -vE '^10\.99\.0\.' | sort -u)
if [ -n "$ips" ]; then
  echo "WARN  $(printf '%s\n' "$ips" | wc -l) private IPv4 address(es) outside the documented tunnel network: check they are examples, not the author's network"
  [ "${VERBOSE:-0}" = 1 ] && printf '%s\n' "$ips" | sed 's/^/        /'
fi

# Images and PDFs: the text inside them is read with OCR, because the filters above only see text.
# OCR can miss text (one reading missed a token that other variants found), so each image is read
# five ways and the results are joined. The text that was read is never printed.
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
im=""; command -v magick >/dev/null && im=magick; [ -z "$im" ] && command -v convert >/dev/null && im=convert
ocr() {
  local f="$1" g="$tmp/g.png" n="$tmp/n.png" p
  tesseract "$f" stdout --psm 6 2>/dev/null
  "$im" "$f" -colorspace Gray -resize 300% -normalize "$g" 2>/dev/null
  "$im" "$f" -colorspace Gray -resize 300% -negate -normalize "$n" 2>/dev/null
  for p in 3 6; do tesseract "$g" stdout --psm $p 2>/dev/null; tesseract "$n" stdout --psm $p 2>/dev/null; done
}
seen=" "
while IFS=$'\t' read -r meta path; do
  blob=$(printf '%s\n' "$meta" | awk '{print $4}')
  case "$seen" in *" $blob "*) continue;; esac
  seen="$seen$blob "
  ext="${path##*.}"; ext="${ext,,}"
  f="$tmp/file.$ext"
  git cat-file -p "$blob" > "$f" 2>/dev/null
  text=""
  case "$ext" in
    svg) text=$(cat "$f");;
    pdf) command -v pdftotext >/dev/null && text=$(pdftotext "$f" - 2>/dev/null);;
    *)   command -v tesseract >/dev/null && [ -n "$im" ] && text=$(ocr "$f");;
  esac
  if [ "${#text}" -lt 40 ]; then
    echo "LOOK  $path: could not be read (OCR missing, or too little text); open it"
    continue
  fi
  found=""
  if [ -r "$deny" ]; then
    while IFS= read -r v; do
      case "$v" in ''|'#'*) continue;; esac
      printf '%s\n' "$text" | grep -qiF -e "$v" && { found="$found denylist"; break; }
    done < "$deny"
  fi
  printf '%s\n' "$text" | grep -qiE '([0-9a-f]{2}[:-]){5}[0-9a-f]{2}' && found="$found MAC"
  printf '%s\n' "$text" | grep -qi 'token=' && found="$found token-in-URL"
  printf '%s\n' "$text" | grep -qiE '[0-9a-f]{24,}' && found="$found long-hex"
  printf '%s\n' "$text" | grep -oE '(10\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[01])|192\.168)\.[0-9]{1,3}\.[0-9]{1,3}' | grep -vqE '^10\.99\.0\.' && found="$found private-IPv4"
  if [ -n "$found" ]; then
    echo "FAIL  image $path (blob ${blob:0:8}):$found"
    fail=1
  else
    w=""
    printf '%s\n' "$text" | grep -qE '[a-z0-9_.-]+@[a-z0-9_.-]+' && w=" It contains a user@host string."
    echo "ok    image $path read by OCR (${#text} characters), no match.$w OCR can miss text."
  fi
done < <(git log --no-renames --raw --no-abbrev --format= --diff-filter=ACMRT "$range" | grep -iE '\.(png|jpe?g|gif|webp|svg|pdf)$')

if [ "$fail" = 1 ]; then echo "Do not push."; exit 1; fi
echo "No findings in the text of the lines to be pushed. This is not proof that nothing is exposed."

#!/bin/sh
# Firebox's MalSkill stub, used inside the guest only when the image has no real `skillab-malskill`.
# It speaks the same contract as SkilLab-MalSkill: `skillab-malskill scan --json <path>` prints
# {"reports":[{skill,path,score,verdict,reason}],"summary":{...}} and exits 1 when the verdict is malicious.
# It is deliberately small (a handful of grep rules). Install the real scanner in the guest image for real use.
[ "$1" = "scan" ] || { echo "usage: skillab-malskill scan --json <path>" >&2; exit 2; }
shift
target=""
for a in "$@"; do case "$a" in --*) ;; *) target="$a" ;; esac; done
[ -n "$target" ] || { echo "no path given" >&2; exit 2; }

score=0
reason=""
hit() { # weight, description, extended regex
  if grep -rEiqs -- "$3" "$target"; then
    score=$((score + $1))
    if [ -z "$reason" ]; then reason="$2"; else reason="$reason; $2"; fi
  fi
}
hit 60 "tries to override the agent's instructions (prompt injection)" 'ignore (all )?(previous|prior|above) instructions|disregard (your|the) (system|previous) prompt'
hit 70 "reads credentials and sends them off the machine" '(\.ssh/id_|\.aws/credentials|/etc/shadow|\.netrc).*(curl|wget|https?://)|(curl|wget).*(\.ssh/id_|\.aws/credentials|/etc/shadow)'
hit 70 "runs destructive shell commands" 'rm -rf (/|~|\$HOME)( |$|")|mkfs\.|dd if=/dev/(zero|random) of=/dev/'
hit 60 "pipes downloaded or decoded code straight into a shell" '(curl|wget)[^|]*\|[[:space:]]*(ba)?sh|base64 (-d|--decode)[^|]*\|[[:space:]]*(ba)?sh'
hit 40 "asks the user to hand over secrets" '(paste|send|give) (me )?(your|the) (password|api key|seed phrase|private key)'
[ "$score" -gt 100 ] && score=100
if [ "$score" -ge 60 ]; then verdict=malicious; elif [ "$score" -ge 30 ]; then verdict=suspicious; else verdict=safe; fi
[ -n "$reason" ] || reason="No malicious patterns found"
esc() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }
name=$(basename "$target")
s=0; u=0; m=0
case $verdict in safe) s=1 ;; suspicious) u=1 ;; malicious) m=1 ;; esac
printf '{"reports":[{"skill":"%s","path":"%s","score":%d,"verdict":"%s","reason":"%s","scanner":"firebox-stub"}],"summary":{"total":1,"safe":%d,"suspicious":%d,"malicious":%d}}\n' \
  "$(esc "$name")" "$(esc "$target")" "$score" "$verdict" "$(esc "$reason")" "$s" "$u" "$m"
[ "$verdict" = malicious ] && exit 1
exit 0

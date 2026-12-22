#!/bin/sh
cd "$(dirname "$0")" || exit 1
PATH="$PATH:/opt/homebrew/bin:/usr/local/bin"
export PATH
if ! command -v node >/dev/null 2>&1; then
  printf '%s\n' 'Priorité utilise Node.js 22 ou plus récent.' 'Installez la version LTS depuis https://nodejs.org/fr puis relancez ce fichier.' 'Appuyez sur Entrée pour quitter.'
  read -r answer
  exit 1
fi
node ./Priorite.mjs
rc=$?
if [ "$rc" -ne 0 ]; then
  printf '%s\n' 'Appuyez sur Entrée pour quitter.'
  read -r answer
fi
exit "$rc"

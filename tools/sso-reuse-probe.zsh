#!/bin/zsh
# Sonda (#10): o tokenid do SSO serve para mais do que uma ligacao? LIGA E DESLIGA A
# VPN REAL: so com o go do CEO e com --liga-a-vpn-real. Nao faz parte do `fctvpn`.
#
#   zsh tools/sso-reuse-probe.zsh --liga-a-vpn-real [--esperas "5 30 60"]   (minutos)
#
# Usa as funcoes do bin/fctvpn sem o alterar. O token vive SO na memoria deste processo:
# nem Keychain, nem ficheiro, argv, ambiente, log ou ecra; ao sair desaparece.
#   A  SSO no browser e ligacao (referencia)
#   B  desliga e volta a ligar com o MESMO token, sem browser
#   C  so se B (ou uma espera) falhar: SSO novo; tem de ligar, senao o teste nao conclui
#   E  so se B ligar: repete depois de cada espera, com a VPN desligada, ate falhar
# Uma recusa nunca e repetida com o mesmo token.
emulate -L zsh
PROBE_WAITS=() PROBE_GO=0
while (( $# )); do
  case $1 in
    --liga-a-vpn-real) PROBE_GO=1; shift ;;
    --esperas) PROBE_WAITS=(${=2:-}); shift $(( $# > 1 ? 2 : 1 )) ;;
    *) print -ru2 -- "argumento invalido: $1"; exit 2 ;;
  esac
done
for w in $PROBE_WAITS; do [[ $w == <0-1440> ]] || { print -ru2 -- "--esperas: minutos inteiros (0 a 1440)"; exit 2 }; done
(( PROBE_GO )) || { print -ru2 -- "isto liga e desliga a VPN real; confirme com --liga-a-vpn-real"; exit 2 }
ulimit -c 0
PROBE_ROOT=${0:A:h:h}
eval "$(sed -e '/^# --- main ---/,$d' -e 's|^VPN_CLI_ROOT=.*|VPN_CLI_ROOT=$PROBE_ROOT|' $PROBE_ROOT/bin/fctvpn)"
QUIET=0 LAST_STATE= TIMEOUT_OVERRIDE= CMD=sso-probe FCT_PREP_SECS=0
typeset -a reply PROBE_ROWS
TOK= TUID= T_ISS=0 NEED_DOWN=0

probe_down() { ( FCT_CLEANUP=(); trap 'fct_cleanup' EXIT; cmd_down -q ); }
probe_end() {
  trap '' INT TERM HUP
  if (( NEED_DOWN )); then NEED_DOWN=0; probe_down || print -ru2 -- "ATENCAO: nao consegui desligar; corra 'fctvpn down'"; fi
  TOK=; TUID=; fct_cleanup
}
trap 'probe_end' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

functions[probe_real_saml]=$functions[fct_saml_login]
probe_sso() {
  probe_real_saml
  TOK=$REPLY; TUID=$FCT_SAML_UID; T_ISS=$SECONDS; REPLY=; FCT_SAML_USER=
  FCT_SECRETS=("$TOK" "$TUID")
}
# A partir daqui o `up` recebe o token da memoria em vez de abrir o browser.
fct_saml_login() { FCT_SAML_USER=; FCT_SAML_UID=$TUID; FCT_SECRETS+=("$TUID"); REPLY=$TOK; log INFO "sonda: token em memoria, sem browser (valor nunca registado)"; }

probe_try() {   # rotulo -> 0 se ligou; desliga sempre a seguir
  local rc age=$(( SECONDS - T_ISS )); PROBE_AGE=$age
  print -r -- "--- $1 (token com ${age}s)"
  NEED_DOWN=1
  ( FCT_CLEANUP=(); trap 'fct_cleanup' EXIT; cmd_up ); rc=$?
  (( rc == 6 )) && rc=0   # ligado; so a verificacao configurada falhou
  PROBE_ROWS+=("$1|${age}s|$(( rc == 0 ))|$rc")
  probe_down || { print -ru2 -- "nao consegui desligar; parei aqui"; exit 1 }
  NEED_DOWN=0
  sleep ${VPN_PROBE_GAP:-5}   # o mesmo intervalo antes de todas as tentativas
  return $rc
}
probe_report() {
  print -r -- ""; print -r -- "tentativa                  idade do token   ligou   codigo"
  local r; local -a f
  for r in $PROBE_ROWS; do f=("${(@s:|:)r}"); printf '%-26s %-16s %-7s %s\n' "$f[1]" "$f[2]" "$( (( f[3] )) && print sim || print nao )" "$f[4]"; done
  print -r -- "RESULTADO: $1"
}
probe_control() {   # idade a que falhou -> conclui
  probe_sso
  if probe_try "C (SSO novo)"; then probe_report "$1"; else probe_report "INCONCLUSIVO: com um token novo tambem nao ligou"; exit 1; fi
}

load_config
[[ "${CFG[BACKEND]}" == forticlient && "${CFG[FORTICLIENT_MODE]}" == real && "${CFG[FORTICLIENT_AUTH]}" == saml && "${CFG[FORTICLIENT_XAUTH]}" == yes ]] \
  || die $EX_CONFIG "a sonda exige BACKEND=forticlient, MODE=real, AUTH=saml e XAUTH=yes"
be preflight up
[[ "$(be state)" == Disconnected ]] && ! forticlient_active || die $EX_CONFLICT "ja ha um tunel; desligue-o antes da sonda"
fct_helper_ensure fresh
probe_sso
probe_try "A (referencia)" || { probe_report "INCONCLUSIVO: a ligacao de referencia falhou"; exit 1; }
if ! probe_try "B (mesmo token, logo)"; then
  probe_control "NAO REUTILIZAVEL depois de uma ligacao e de um 'fctvpn down'"; exit 0
fi
LAST_OK=$PROBE_AGE
for w in $PROBE_WAITS; do
  print -r -- "a esperar $w min com a VPN desligada (Ctrl-C termina)"
  sleep $(( w * ${VPN_PROBE_MIN:-60} ))
  if ! probe_try "E (+$w min)"; then
    probe_control "REUTILIZAVEL logo a seguir; recusado com ${PROBE_AGE}s, o ultimo aceite tinha ${LAST_OK}s"; exit 0
  fi
  LAST_OK=$PROBE_AGE
done
probe_report "REUTILIZAVEL; ainda aceite com $(( LAST_OK ))s (limite nao encontrado)"

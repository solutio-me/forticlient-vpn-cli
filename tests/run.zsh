#!/bin/zsh
# Testes offline do comando vpn. Nao liga nem desliga nenhuma VPN real e
# nao depende do estado do Mac: scutil, pgrep, ifconfig, route, dscacheutil
# sao substituidos pelos de tests/fakebin. So stat, sed, plutil, xxd e o
# auxiliar libexec/fct-msg.swift (compilado para a cache) sao reais. O backend
# forticlient e testado contra um socket armadilha: nunca o socket real.
emulate -L zsh
here=${0:A:h}
VPN=$here/../bin/fctvpn
T=$(mktemp -d "${TMPDIR:-/tmp}/vpn-cli-test.XXXXXX"); T=${T:A}
# Higiene do Keychain: se a suite morrer a meio, o keychain de teste e apagado antes do rm.
KC=''
trap '[[ -n "$KC" && -e "$KC" ]] && /usr/bin/timeout 10 /usr/bin/security delete-keychain "$KC" </dev/null >/dev/null 2>&1; command rm -rf "$T"' EXIT
export FAKE_DIR=$T/fake VPN_CLI_CONFIG=$T/config VPN_CLI_LOG=$T/vpn-cli.log
export VPN_CLI_SCUTIL=$here/fakebin/scutil
export PATH="$here/fakebin:$PATH"
# 0.14.0 (SSO): rede de seguranca. Nenhum teste abre o browser real nem fala com o
# gateway real: por omissao o SSO aponta para uma porta fechada em 127.0.0.1 e
# para um "browser" que so regista. Os testes de SSO trocam-nos pelo mock.
print -r -- $'#!/bin/sh\nprintf "%s\\n" "$1" >> '"$T"$'/no-browser.log\nexit 0' > $T/no-browser; chmod 755 $T/no-browser
export VPN_CLI_SAML_BASE=http://127.0.0.1:1 VPN_CLI_SAML_OPEN=$T/no-browser
mkdir -p $FAKE_DIR
pass=0 fail=0

# reset_fake [estado-legado] [forti]
# 1.o arg: estado do servico IPSec "Test VPN" no scutil falso (legado do backend
#   scutil, removed in 0.17.0; hoje so o backend 'demo' le estado, de demo_state).
# 2.o arg: estado do servico NE do FortiClient (detecao via `scutil --nc list`).
reset_fake() {
  command rm -f $FAKE_DIR/*(N)
  print -r -- "${1:-Disconnected}" > $FAKE_DIR/state
  print ${2:-Disconnected} > $FAKE_DIR/forti
  : > $FAKE_DIR/calls; : > $FAKE_DIR/procs
}
fake() { print -r -- "$2" > $FAKE_DIR/$1 }
cfg() { cfg_guard "$1"; print -r -- "$1" > $VPN_CLI_CONFIG; chmod 600 $VPN_CLI_CONFIG }
# Guarda (0.12.0): nenhum config de teste em modo real pode ler o Keychain do
# login (a PSK real existe nesta maquina). Com a PSK ligada (omissao yes), o
# FORTICLIENT_PSK_KEYCHAIN tem de estar em $T; senao a suite para ja.
cfg_guard() {
  local c=$1 mode=dry-run psk=yes kc= pass=yes pkc= auth=password l
  for l in ${(f)c}; do
    case $l in
      FORTICLIENT_MODE=*) mode=${l#*=} ;;
      FORTICLIENT_PSK_FROM_KEYCHAIN=*) psk=${l#*=} ;;
      FORTICLIENT_PSK_KEYCHAIN=*) kc=${l#*=} ;;
      FORTICLIENT_PASS_FROM_KEYCHAIN=*) pass=${l#*=} ;;
      FORTICLIENT_PASS_KEYCHAIN=*) pkc=${l#*=} ;;
      FORTICLIENT_AUTH=*) auth=${l#*=} ;;
    esac
  done
  if [[ $mode == real && $psk != no && $kc != $T/* ]]; then
    print -r -- "ABORTADO: config de teste leria a PSK do Keychain do login (FORTICLIENT_PSK_KEYCHAIN fora de \$T)"; exit 99
  fi
  # 0.13.0: o mesmo para a password do utilizador (omissao yes).
  if [[ $mode == real && $pass != no && $pkc != $T/* ]]; then
    print -r -- "ABORTADO: config de teste leria a password do Keychain do login (FORTICLIENT_PASS_KEYCHAIN fora de \$T)"; exit 99
  fi
  # 0.14.0: o SSO real abriria o browser no gateway real.
  if [[ $mode == real && $auth == saml && ( "${VPN_CLI_SAML_BASE:-}" != http://127.0.0.1:* || "${VPN_CLI_SAML_OPEN:-}" != $T/* ) ]]; then
    print -r -- "ABORTADO: config de teste com SSO real sem VPN_CLI_SAML_BASE/VPN_CLI_SAML_OPEN de teste"; exit 99
  fi
}
ok()  { (( pass++ )); print "ok   $1" }
ko()  { (( fail++ )); print "FAIL $1"; [[ -n "${2:-}" ]] && print -r -- "$2" | sed 's/^/     /' }
expect() { # nome codigo-esperado comando...
  local name=$1 want=$2; shift 2
  OUT=$("$@" 2>&1); local got=$?
  (( got == want )) && ok "$name" || ko "$name: esperado $want, obtido $got" "$OUT"
}
contains()     { [[ "$OUT" == *"$2"* ]] && ok "$1" || ko "$1: falta '$2'" "$OUT" }
not_contains() { [[ "$OUT" != *"$2"* ]] && ok "$1" || ko "$1: nao devia ter '$2'" "$OUT" }
called()       { grep -qF -- "$2" $FAKE_DIR/calls && ok "$1" || ko "$1" "$(cat $FAKE_DIR/calls)" }
not_called()   { ! grep -qF -- "$2" $FAKE_DIR/calls && ok "$1" || ko "$1" "$(cat $FAKE_DIR/calls)" }

# Config minima valida do unico backend (forticlient), em dry-run. Serve de
# veiculo para os testes de nucleo (parse, validacao, segredos, rota). O PSK/PASS
# do Keychain ficam desligados: o dry-run nem os leria, mas evita qualquer duvida.
FC0=$'BACKEND=forticlient\nFORTICLIENT_VPNNAME=testvpn\nFORTICLIENT_SERVER=vpn.example.org\nFORTICLIENT_PSK_FROM_KEYCHAIN=no\nFORTICLIENT_PASS_FROM_KEYCHAIN=no'
reset_fake

print "== argumentos"
expect "help"                       0 $VPN help;           contains "help lista codigos" "Exit codes"
expect "comando desconhecido"       2 $VPN nada
for c in help version config; do expect "$c com argumento a mais (B7)" 2 $VPN $c extra; done

print "== configuracao"
command rm -f $VPN_CLI_CONFIG
expect "config em falta"            3 $VPN status
cfg "BACKEND=wireguard";            expect "backend invalido" 3 $VPN status
cfg "BACKEND=scutil";               expect "BACKEND=scutil retirado -> erro de migracao" 3 $VPN status; contains "mensagem de migracao do scutil" "removed in 0.17.0"
cfg $'BACKEND=scutil\nSCUTIL_SERVICE=Legado'; expect "scutil legado (com SCUTIL_SERVICE) -> erro de migracao" 3 $VPN status; contains "migracao aponta forticlient" "BACKEND=forticlient"
cfg "$FC0"$'\nFOO=1'; expect "chave desconhecida" 3 $VPN status
cfg "$FC0"$'\nCONNECT_TIMEOUT=abc'; expect "timeout invalido" 3 $VPN status
cfg "$FC0"$'\nCHECK_ROUTE=192.168.100.0'; expect "CHECK_ROUTE invalido" 3 $VPN status
cfg "$FC0"$'\n$(touch '$T$'/pwn)'; expect "linha com codigo" 3 $VPN status
[[ ! -e $T/pwn ]] && ok "linha com codigo nao executou" || ko "linha com codigo executou"
cfg "$FC0"; chmod 666 $VPN_CLI_CONFIG; expect "config com escrita global" 3 $VPN status
cfg $'BACKEND=openfortivpn\nOFV_HOST=vpn.example.org'; expect "backend openfortivpn retirado" 3 $VPN status
cfg "$FC0"$'\nOFV_HOST=vpn.example.org'; expect "chaves OFV_* desconhecidas" 3 $VPN status
expect "subcomando sudoers retirado" 2 $VPN sudoers
expect "subcomando launchd-plist retirado" 2 $VPN launchd-plist

print "== M1: segredos nunca no ecra nem no log"
: > $VPN_CLI_LOG
for line in 'VPN_PASSWORD=s3gr3d0XYZ' 'password=s3gr3d0XYZ' 'VPN_PASSWORD = s3gr3d0XYZ' 'otp: s3gr3d0XYZ' 'Ofv_Psk=s3gr3d0XYZ'; do
  cfg "$FC0"$'\n'"$line"
  expect "recusa '${line%%[=:]*}'" 3 $VPN status; not_contains "sem segredo no ecra" "s3gr3d0XYZ"
done
! grep -q s3gr3d0XYZ $VPN_CLI_LOG && ok "sem segredo no log" || ko "segredo no log"
[[ "$(stat -f %Lp $VPN_CLI_LOG)" == 600 ]] && ok "log com modo 600" || ko "log com modo $(stat -f %Lp $VPN_CLI_LOG)"

print "== B1: permissoes seguem links"
print -r -- "$FC0" > $T/real-config; chmod 666 $T/real-config
command rm -f $VPN_CLI_CONFIG; ln -s $T/real-config $VPN_CLI_CONFIG
expect "symlink para ficheiro 666 recusado" 3 $VPN status
command rm -f $VPN_CLI_CONFIG

print "== B3: ROUTE_PROBE_IP por omissao"
for pair in 192.168.100.0/24:192.168.100.1 10.1.1.10/32:10.1.1.10 10.1.1.255/32:10.1.1.255 10.1.1.77/24:10.1.1.1 10.0.0.0/8:10.0.0.1; do
  cfg "$FC0"$'\nCHECK_ROUTE='"${pair%%:*}"
  expect "probe de ${pair%%:*}" 0 $VPN config; contains "probe de ${pair%%:*} = ${pair#*:}" "ROUTE_PROBE_IP=${pair#*:}"
done

print "== backend de teste 'demo' (ponto de extensao + veiculo dos testes de nucleo)"
# O unico backend real e o forticlient (so dry-run/socket). A logica de NUCLEO,
# agnostica ao backend (estados, espera com timeout, verificacao de rota e DNS,
# deteccao do FortiClient por um backend que nao e o dele), passa a ser exercitada
# por um backend "demo" que implementa o contrato com ficheiros -- antes testada
# via scutil. O demo le o estado de $FAKE_DIR/demo_state (consome uma linha por
# leitura, como o scutil falso de outrora) e, no start, copia $FAKE_DIR/demo_onstart.
X=$T/vpn-ext
sed -e 's/^readonly BACKENDS=(\(.*\))$/readonly BACKENDS=(\1 demo)/' \
    -e 's/^  DNS_TIMEOUT           "5"$/  DNS_TIMEOUT           "5"\
  DEMO_NAME             ""/' $VPN > $X
python3 -I - "$X" <<'PYEOF'
import sys
p=sys.argv[1]; s=open(p).read()
demo = r"""
be_demo_validate()     { [[ -n "${CFG[DEMO_NAME]}" ]] || die $EX_CONFIG "DEMO_NAME obrigatorio" }
be_demo_preflight()    { [[ -e $FAKE_DIR/demo_missing ]] && die $EX_BACKEND "demo inexistente"; return 0 }
be_demo_state() {
  local f=$FAKE_DIR/demo_state
  [[ -e $f ]] || { print Disconnected; return }
  head -n1 $f
  (( $(wc -l < $f) > 1 )) && { tail -n +2 $f > $f.n; mv $f.n $f }
}
be_demo_start() {
  if [[ -e $FAKE_DIR/demo_onstart ]]; then cp $FAKE_DIR/demo_onstart $FAKE_DIR/demo_state
  else print Connected > $FAKE_DIR/demo_state; fi
  : > $FAKE_DIR/demo_pending
}
be_demo_stop()         { print Disconnected > $FAKE_DIR/demo_state }
be_demo_cancel()       { command rm -f $FAKE_DIR/demo_pending }
be_demo_label()        { print -r -- "demo (${CFG[DEMO_NAME]})" }
be_demo_tunnel_iface() { print -r -- 'utun<->' }
be_demo_status_json()  { print -rn -- ',"demo":true' }
be_demo_status_text()  { print -r -- "demo:        extra" }
"""
s=s.replace("# --- main ---", demo + "\n# --- main ---", 1)
open(p,'w').write(s)
PYEOF
chmod +x $X
grep -q 'readonly BACKENDS=(.* demo)' $X && ok "copia com backend demo" || ko "sed do ponto de extensao"
grep -qE '^  DEMO_NAME ' $X && ok "DEMO_NAME injetada no CFG da copia" || ko "DEMO_NAME nao injetada no CFG"

DN=$'BACKEND=demo\nDEMO_NAME=x'

# -- Contrato do backend: validate proprio, status, json extra, opcao invalida
reset_fake
cfg $'BACKEND=demo';                 expect "demo: validate proprio" 3 $X status; contains "msg demo" "DEMO_NAME obrigatorio"
cfg "$DN"$'\nCHECK_ROUTE=10.0.0.0/8'
reset_fake;                          expect "demo: status desligado" 4 $X status;        contains "status_text" "demo:        extra"
expect "demo: json extra"            4 $X status --json; contains "status_json" '"demo":true'
print -r -- "$OUT" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); assert d["state"]=="Disconnected"' && ok "demo: json valido" || ko "demo: json valido" "$OUT"
expect "demo: status opcao invalida" 2 $X status --xpto

# -- Estados lidos do backend (sequencia consumida, como no scutil de outrora)
cfg "$DN"
reset_fake; fake demo_state Connecting;  expect "demo: status a ligar" 10 $X status -q
reset_fake; fake demo_state Connected;   expect "demo: status ligado"  0 $X status -q

# -- up + verificacao de rota: LAN (6), por utun (0), por ppp0 (6, tunel fica de pe)
cfg "$DN"$'\nCHECK_ROUTE=10.20.0.0/16'
reset_fake; fake demo_onstart $'Connecting\nConnecting\nConnected'
expect "demo: up liga mas rota sai pela LAN" 6 $X up
[[ -e $FAKE_DIR/demo_pending ]] && ok "demo: up chamou start" || ko "demo: up sem start"
contains "demo: rota pela LAN detetada" "does NOT leave through the tunnel"
reset_fake; fake demo_onstart $'Connecting\nConnected'; fake route_iface utun4
expect "demo: up liga com rota por utun" 0 $X up; contains "demo: label" "demo (x)"
reset_fake; fake demo_onstart $'Connecting\nConnected'; fake route_iface ppp0
expect "demo: B4 ppp0 nao conta" 6 $X up
contains "demo: 6 diz que o tunel fica de pe" "CONNECTED (the tunnel stays up), but the configured check"
[[ "$(cat $FAKE_DIR/demo_state)" == Connected ]] && ok "demo: 6 o tunel fica ligado" || ko "demo: 6 estado" "$(cat $FAKE_DIR/demo_state)"

# -- CHECK_ROUTE = rede local (so aviso) e vazio (nao verifica)
cfg "$DN"$'\nCHECK_ROUTE=192.168.100.0/24'
reset_fake; fake demo_onstart $'Connecting\nConnected'
expect "demo: CHECK_ROUTE rede local -> 0" 0 $X up; contains "demo: colisao com a rede local" "is the local network (en1), not the VPN's"
cfg "$DN"; reset_fake; fake demo_onstart $'Connecting\nConnected'
expect "demo: CHECK_ROUTE vazio -> 0" 0 $X up; contains "demo: rota nao configurada" "check not configured"
not_called "demo: CHECK_ROUTE vazio nao consulta rotas" "route "

# -- up: opcao de timeout invalida, timeout atingido, tentativa morre, nunca arranca
cfg "$DN"$'\nCHECK_ROUTE=10.20.0.0/16'
reset_fake; fake demo_onstart Connecting
expect "demo: up -t invalido" 2 $X up --timeout abc
expect "demo: up timeout" 5 $X up -t 2; contains "demo: mensagem timeout" "did not connect within 2s"
reset_fake; fake demo_onstart $'Connecting\nConnecting\nDisconnected'
expect "demo: B2 tentativa morre -> 1" 1 $X up -t 30; contains "demo: mensagem failed" "failed"
reset_fake; fake demo_onstart Disconnected
expect "demo: B2 nunca arranca -> 1" 1 $X up -t 3

# -- DNS: resolve, nao resolve, timeout (estado ja Connected)
cfg "$DN"$'\nCHECK_ROUTE=\nDNS_TEST_NAME=intra.example'
reset_fake; fake demo_state Connected; fake dns 10.0.0.53; expect "demo: dns resolve" 0 $X up
reset_fake; fake demo_state Connected;                     expect "demo: dns nao resolve" 6 $X up
cfg "$DN"$'\nCHECK_ROUTE=\nDNS_TEST_NAME=intra.example\nDNS_TIMEOUT=1'
reset_fake; fake demo_state Connected; fake dns 10.0.0.53; fake dns_sleep 3
expect "demo: dns lento -> timeout" 6 $X up; contains "demo: mensagem dns timeout" "timeout resolving"

# -- Deteccao do FortiClient por um backend que NAO e o dele: recusa 'up' e avisa (two active tunnels)
cfg "$DN"
reset_fake Disconnected Connected; expect "demo: up recusado c/ servico FortiClient" 7 $X up
[[ ! -e $FAKE_DIR/demo_pending ]] && ok "demo: nao arrancou com FortiClient ativo" || ko "demo: arrancou com FortiClient ativo"
reset_fake; print "501 /Library/Application Support/Fortinet/FortiClient/bin/iked" > $FAKE_DIR/procs
expect "demo: up recusado c/ iked" 7 $X up
reset_fake Connected Connected; fake demo_state Connected; fake ifconfig_extra $'utun9: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\n\tinet 10.0.3.4 --> 10.0.3.4 netmask 0xffffffff'
expect "demo: status avisa two active tunnels" 0 $X status; contains "demo: aviso de two active tunnels" "two active tunnels"
reset_fake; fake ifconfig_extra $'utun9: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\n\tinet 10.0.3.4 --> 10.0.3.4 netmask 0xffffffff'
expect "demo: status avisa utun 10.0" 4 $X status; contains "demo: FortiClient ativo" "tunnel ACTIVE"

# -- down: liga->stop->desligado; already disconnected nao faz nada; cancel desfaz pendentes
cfg "$DN"
reset_fake; fake demo_state Connected; expect "demo: down" 0 $X down
[[ "$(cat $FAKE_DIR/demo_state)" == Disconnected ]] && ok "demo: down chamou stop" || ko "demo: down sem stop" "$(cat $FAKE_DIR/demo_state)"
reset_fake; fake demo_onstart $'Connecting\nConnected'; fake route_iface utun2
$X up >/dev/null 2>&1; [[ -e $FAKE_DIR/demo_pending ]] && ok "demo: start deixou pendente" || ko "demo: start sem pendente"
$X down >/dev/null 2>&1
[[ ! -e $FAKE_DIR/demo_pending ]] && ok "demo: down chamou cancel" || ko "demo: down sem cancel"
reset_fake; expect "demo: down already disconnected" 0 $X down

# -- preflight indisponivel -> 8; backend incompleto -> 3; help lista backends
cfg "$DN"; fake demo_missing 1; expect "demo: preflight -> 8" 8 $X up
command rm -f $FAKE_DIR/demo_missing
expect "demo: help lista backends" 0 $X help; contains "demo: lista backends" "Backends: forticlient, demo"
cfg "$DN"; expect "demo: backend sem fcprofile -> 2" 2 $X fcprofile
sed -i '' '/^be_demo_tunnel_iface/d' $X
expect "demo: backend incompleto -> 3" 3 $X status; contains "demo: msg incompleto" "be_demo_tunnel_iface is missing"

# -- o forticlient continua a funcionar na copia
cfg "$FC0"; reset_fake
expect "forticlient continua a funcionar na copia" 4 $X status

print "== backend forticlient (modo simulado)"
# Socket armadilha: se o vpn abrisse o socket de controlo, a ligacao ficava
# contada aqui. O vpn aponta para ele via VPN_CLI_FCT_SOCKET (o real nunca e usado).
export VPN_CLI_EMS_ID_FILE=$T/ems_id.conf VPN_CLI_FCT_SOCKET=$T/fct.sock VPN_CLI_FCT_HOME=$T/fct-home VPN_CLI_REQUEST_ID=7
export VPN_CLI_CACHE=${VPN_CLI_TEST_CACHE:-${TMPDIR:-/tmp}/vpn-cli-test-cache}
mkdir -p $VPN_CLI_FCT_HOME
python3 -I -c '
import os, socket, sys
p, out = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind(p); s.listen(5); s.settimeout(0.2)
open(out, "w").write("0")
n = 0
while os.path.exists(p):
    try:
        c, _ = s.accept(); n += 1; open(out, "w").write(str(n)); c.close()
    except socket.timeout:
        pass
' $VPN_CLI_FCT_SOCKET $T/fct-accepts &
TRAP_PID=$!
for i in {1..50}; do [[ -S $VPN_CLI_FCT_SOCKET ]] && break; sleep 0.1; done
[[ -S $VPN_CLI_FCT_SOCKET ]] && ok "socket armadilha ativo" || ko "socket armadilha nao arrancou"

# Modo real (0.9.0): NUNCA contra a armadilha nem contra o socket real. realx
# corre o comando com VPN_CLI_FCT_SOCKET num socket inexistente ($T/sem-socket)
# ou, com RSOCK, no mock abaixo. A armadilha continua a provar 0 ligacoes.
realx() { env VPN_CLI_FCT_SOCKET=${RSOCK:-$T/sem-socket} "$@" }
[[ "$VPN_CLI_FCT_SOCKET" == $T/* ]] && ok "socket de teste dentro de \$T (nunca o real)" || { ko "VPN_CLI_FCT_SOCKET fora de \$T"; exit 1 }
# Mock do fctctld: aceita, le cabecalho + corpo (comprimento do offset 0),
# guarda os bytes em $T/mock-rx.bin, conta as ligacoes e segue $T/mock.scn
# (chave=valor): reply=<hex>[,<hex>...] (vazio = nenhuma; varias = mensagens
# assincronas no MESMO fd, separadas por gap=<s>, omissao 0.3), action=close|hold,
# (fd = o tunel cai quando o cliente fecha o socket, sec. 36),
# tunnel=up|down|none (escreve/apaga o ifconfig_extra do FAKE_DIR); com tunnel=up,
# addr=<ip> (IP atribuido) e utun_delay=<s> (a interface aparece mais tarde).
MOCK=$T/mock.sock
python3 -I -c '
import os, socket, struct, sys, threading, time
p, d, fake = sys.argv[1], sys.argv[2], sys.argv[3]
def drop():
    for f in ("/ifconfig_extra", "/route_iface"):
        if os.path.exists(fake + f): os.remove(fake + f)
def tied(c):          # como o fctctld real: o tunel cai pouco depois de o cliente fechar o fd
    c.settimeout(None)
    try:
        while c.recv(4096): pass
    except OSError: pass
    c.close(); time.sleep(0.5); drop(); open(d + "/fd-closed", "a").write("x")
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind(p); s.listen(5); s.settimeout(0.2)
open(d + "/mock-n", "w").write("0")
n = 0
UTUN = "utun9: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\n\tinet 10.0.3.4 --> 10.0.3.4 netmask 0xffffffff\n"
def recvn(c, k):
    b = b""
    while len(b) < k:
        x = c.recv(k - len(b))
        if not x: break
        b += x
    return b
while os.path.exists(p):
    try:
        c, _ = s.accept()
    except socket.timeout:
        continue
    n += 1; open(d + "/mock-n", "w").write(str(n))
    scn = dict(l.split("=", 1) for l in open(d + "/mock.scn").read().split() if "=" in l)
    c.settimeout(5)
    h = recvn(c, 20); body = b""
    if len(h) == 20:
        L = struct.unpack("<I", h[:4])[0]
        if 20 <= L <= 0x10000: body = recvn(c, L - 20)
    open(d + "/mock-rx.bin", "wb").write(h + body)
    t = scn.get("tunnel", "none")
    if t == "up":
        # addr=: IP que o gateway atribui (omissao 10.0.3.4); utun_delay=: a interface so
        # aparece N s depois (mode-config apos o p2up, #1).
        a = scn.get("addr", "10.0.3.4")
        u = UTUN.replace("10.0.3.4", a)
        def up(u=u):
            open(fake + "/ifconfig_extra", "w").write(u); open(fake + "/route_iface", "w").write("utun9")
        dl = float(scn.get("utun_delay", "0"))
        if dl > 0: threading.Timer(dl, up).start()
        else: up()
    if t == "down":
        for f in ("/ifconfig_extra", "/route_iface"):
            if os.path.exists(fake + f): os.remove(fake + f)
    for k, m in enumerate(x for x in scn.get("reply", "").split(",") if x):
        if k: time.sleep(float(scn.get("gap", "0.3")))
        try: c.sendall(bytes.fromhex(m))
        except OSError: break
    if scn.get("action") == "fd": threading.Thread(target=tied, args=(c,), daemon=True).start(); continue
    if scn.get("action") == "hold": time.sleep(float(scn.get("hold", "3")))
    c.close()
' $MOCK $T $FAKE_DIR &
MOCK_PID=$!
print -r -- "action=close" > $T/mock.scn
for i in {1..50}; do [[ -S $MOCK ]] && break; sleep 0.1; done
[[ -S $MOCK ]] && ok "mock do fctctld ativo" || ko "mock nao arrancou"
mock_n() { cat $T/mock-n }
scn() { print -r -- "$*" | tr ' ' '\n' > $T/mock.scn }

# Processos `fct-msg hold` vivos (pode haver um real, do utilizador: nunca se toca nele).
holds() { command ps -axo pid=,command= | awk '$2=="fct-msg" && $3=="hold" { print $1 }' }
HOLDS0=$(holds)

# PSK desligada na base dos testes: a omissao (yes) leria o Keychain do login.
FC=$'BACKEND=forticlient\nFORTICLIENT_VPNNAME=example-vpn\nFORTICLIENT_SERVER=vpn.example.com:443\nFORTICLIENT_USER=utilizador.teste@example.com\nFORTICLIENT_PSK_FROM_KEYCHAIN=no\nFORTICLIENT_PASS_FROM_KEYCHAIN=no'
reset_fake
cfg $'BACKEND=forticlient\nFORTICLIENT_SERVER=x.example';      expect "forticlient: VPNNAME obrigatorio" 3 $VPN status
cfg "$FC"$'\nFORTICLIENT_MODE=xpto';                           expect "forticlient: MODE invalido" 3 $VPN status
cfg "$FC"$'\nFORTICLIENT_PASSWORD=s3gr3d0XYZ';                 expect "forticlient: password no config recusada" 3 $VPN status
not_contains "sem segredo no ecra" "s3gr3d0XYZ"
cfg "$FC"; VPN_CLI_FCT_HOME=$T/nao-existe expect "forticlient: FortiClient ausente -> 8" 8 $VPN status

print "   (a compilar o auxiliar fct-msg se a cache estiver vazia; pode demorar)"
expect "selecao de backend: status forticlient" 4 $VPN status
contains "label forticlient"        'forticlient (profile "example-vpn", dry-run)'
contains "status por leitura local" "source:      local reading"
not_contains "status nao monta mensagem" "[dry-run]"
expect "status --json"              4 $VPN status --json
print -r -- "$OUT" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); assert d["backend"]=="forticlient" and d["dry_run"] is True and d["state_source"]=="local"' \
  && ok "json com dry_run" || ko "json com dry_run" "$OUT"
fake ifconfig_extra $'utun9: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\n\tinet 10.0.3.4 --> 10.0.3.4 netmask 0xffffffff'
expect "estado so de leitura: utun na faixa do perfil -> ligado" 0 $VPN status -q
reset_fake

expect "up simulado -> 11"          11 $VPN up
contains "connect: msgtype 1"       "msgtype:    1 (connect)"
contains "connect: kind 0"          "kind:       0 (ipsec_control channel)"
contains "cabecalho: request_id"    '"request_id":7'
contains "cabecalho: comprimento total" '"length":29376,' 
contains "nada enviado"             "NOTHING sent; the socket $VPN_CLI_FCT_SOCKET was not opened"
# Valores do perfil real (sec. 12.1/12.2), opcao A do xauth por omissao. O parse
# so lista strings nao vazias e inteiros diferentes de zero.
FIELDS_A='"fields":{"adv_settings_enabled":1,"dh_group":20,"dh_groups_new":"20","dpd_enabled":1,"exg_mode":"aggressive","ike_saml_port":4433,"ike_version":2,"key_life":86400,"mode_cfg_enabled":1,"natt_enabled":1,"p2_dh_group":20,"p2_key_life":43200,"p2_key_life_kbytes":5120,"p2_pfs_enabled":1,"p2_proposals":"AES128|SHA1,AES256|SHA256","password":"x","proposals":"AES128|SHA1,AES256|SHA256","server":"vpn.example.com","sso_enabled":1,"tcp_port":443,"udp_port":4500,"user":"<REDACTED>","vip_enabled":1,"vpnname":"example-vpn","xauth_enabled":1}'
contains "campos do connect: perfil sec. 12.1 + fase 2 (sec. 13.3), opcao A (sem ori_server/p12path, host sem porta)" "$FIELDS_A"
contains "connect mostra a opcao A" "xauth:      option A (xauth_enabled=1"
contains "pacote de 29376 bytes"    '"packet_bytes":29376'
contains "corpo zero-preenchido"    '"nonzero_outside_fields":0'
contains "comprimento coerente"     '"length_ok":true'
contains "struct ipsec_conn_config" "struct ipsec_conn_config (0x72ac bytes)"
not_contains "nada de NSKeyedArchiver" "bplist00"
not_contains "utilizador redigido no ecra" "utilizador.teste"
! grep -q "utilizador.teste" $VPN_CLI_LOG && ok "utilizador fora do log" || ko "utilizador no log"
not_called "up simulado nao mexe na rede (sem --nc start)" "--nc start"
expect "down simulado -> 11"        11 $VPN down
contains "disconnect: msgtype 5"    "msgtype:    5 (disconnect)"
contains "disconnect: so o server (sec. 12.3)" '"fields":{"server":"vpn.example.com"}'
contains "disconnect: 148 bytes"    '"packet_bytes":148'
contains "disconnect: comprimento 148" '"length":148,'
contains "disconnect: corpo"        "body:       server (128 bytes); packet 148 bytes"
expect "up -q simulado"             11 $VPN up -q
[[ -z "$OUT" ]] && ok "up -q sem saida" || ko "up -q com saida" "$OUT"

cfg "$FC"$'\nFORTICLIENT_MODE=real'
expect "modo real sem socket: up -> 8" 8 realx $VPN up; contains "mensagem" "the FortiClient socket does not exist"
expect "modo real desligado: down -> 0 sem enviar" 0 realx $VPN down; contains "already disconnected" "already disconnected"
expect "modo real: status so leitura" 4 realx $VPN status -q

print "== fct-msg: cabecalho + struct ipsec_conn_config (re-fctctld.md sec. 11)"
H=$VPN_CLI_CACHE/fct-msg-$(shasum -a 256 $here/../libexec/fct-msg.swift | cut -c1-16)
[[ -x $H ]] && ok "auxiliar compilado em cache" || ko "auxiliar nao compilado: $H"
S64=$(printf 's%.0s' {1..64}); S127=$(printf 'h%.0s' {1..127}); S128=$(printf 'p%.0s' {1..128}); S80=$(printf 'k%.0s' {1..80})
print -rN -- vpnname=perfil-ç 'server=a b"c' 'user=x=y' password=pw auth_method=1 cert_storage=2 \
  preshared_key=PSK adv_settings_enabled=3 xauth_enabled=4 | $H build --kind 0 --msgtype 1 --request-id 4294967301 > $T/m.bin
print -rN -- vpnname=$S64 server=$S127 user=$S64 password=$S128 preshared_key=$S80 | $H build --msgtype 1 > $T/m-max.bin
size=$(wc -c < $T/m.bin | tr -d ' ')
(( size == 0x72c0 )) && ok "pacote com exatamente 0x72c0 = 29376 bytes" || ko "tamanho $size"
hdr=$(head -c 20 $T/m.bin | xxd -p | tr -d '\n')
le32() { local h=$1; print $(( 16#${h[7,8]}${h[5,6]}${h[3,4]}${h[1,2]} )) }
(( $(le32 ${hdr[1,8]}) == size ))      && ok "cabecalho: offset 0 = comprimento total (0x72c0)" || ko "comprimento" "$hdr"
(( $(le32 ${hdr[9,16]}) == 0 ))        && ok "cabecalho: offset 4 = kind 0" || ko "kind" "$hdr"
(( $(le32 ${hdr[17,24]}) == 1 ))       && ok "cabecalho: offset 8 = msgtype 1 (connect)" || ko "msgtype" "$hdr"
(( $(le32 ${hdr[25,32]}) == 5 && $(le32 ${hdr[33,40]}) == 1 )) && ok "cabecalho: request_id de 64 bits (lo/hi)" || ko "request_id" "$hdr"
# Parser independente (Python): offsets absolutos do sec. 11.2 e zero-fill byte a byte.
OUT=$(python3 -I - $T/m.bin $T/m-max.bin <<'PYS' 2>&1
import struct, sys
d = open(sys.argv[1], "rb").read()
F = [("server",0x14,128), ("user",0x94,65), ("password",0xd5,129), ("preshared_key",0x160,81), ("vpnname",0x71f0,65)]
I = [("auth_method",0x158), ("cert_storage",0x15c), ("adv_settings_enabled",0x4760), ("xauth_enabled",0x4bb0)]
want_s = {"server": 'a b"c'.encode(), "user": b"x=y", "password": b"pw", "preshared_key": b"PSK", "vpnname": "perfil-ç".encode()}
want_i = {"auth_method": 1, "cert_storage": 2, "adv_settings_enabled": 3, "xauth_enabled": 4}
assert len(d) == 0x72c0 and len(d) - 0x14 == 0x72ac, len(d)
assert struct.unpack_from("<III", d, 0) == (0x72c0, 0, 1)
used = set(range(20))
for n, o, sz in F:
    v = want_s[n]
    assert d[o:o+len(v)] == v, (n, d[o:o+len(v)])
    assert d[o+len(v)] == 0, n + ": sem terminador"
    used |= set(range(o, o+len(v)))
for n, o in I:
    assert struct.unpack_from("<I", d, o)[0] == want_i[n], n
    used |= set(range(o, o+4))
stray = [i for i in range(len(d)) if i not in used and d[i] != 0]
assert not stray, "bytes fora dos campos: %r" % stray[:10]
print("offsets-ok zero-fill-ok")
m = open(sys.argv[2], "rb").read()
assert len(m) == 0x72c0
for n, o, sz in F:
    assert m[o+sz-1] == 0 and m[o+sz-2] != 0, n + ": maximo sem terminador no ultimo byte"
print("limites-ok")
PYS
)
contains "struct: server@0x14 user@0x94 password@0xd5 psk@0x160 vpnname@0x71f0 (e ints)" "offsets-ok"
contains "struct: zero-fill fora dos campos" "zero-fill-ok"
contains "struct: strings no limite ficam terminadas em NUL" "limites-ok"
OUT=$($H parse < $T/m.bin)
print -r -- "$OUT" | python3 -I -c '
import json, sys
d = json.load(sys.stdin)
assert d["fields"] == {"vpnname": "perfil-ç", "server": "a b\"c", "user": "x=y", "password": "pw", "preshared_key": "<REDACTED>",
                       "auth_method": 1, "cert_storage": 2, "adv_settings_enabled": 3, "xauth_enabled": 4}, d["fields"]
assert d["header"]["msgtype"] == 1 and d["header"]["kind"] == 0 and d["header"]["request_id"] == 4294967301
assert d["length_ok"] and d["size_ok"] and d["packet_bytes"] == 29376 and d["nonzero_outside_fields"] == 0 and d["unterminated"] == []
' && ok "round-trip build -> parse" || ko "round-trip" "$OUT"
OUT=$($H layout)
print -r -- "$OUT" | python3 -I -c '
import json, sys
d = json.load(sys.stdin)
m = {f["name"]: (f["offset"], f["size"]) for f in d["fields"]}
assert d["struct_size"] == 0x72ac and d["packet_size"] == 0x72c0
assert m["server"] == (0x14,128) and m["user"] == (0x94,65) and m["password"] == (0xd5,129) and m["preshared_key"] == (0x160,81) and m["vpnname"] == (0x71f0,65)
' && ok "layout publica o mapa do sec. 11.2" || ko "layout" "$OUT"
for f in ori_server=x p12path=/a.p12; do
  print -rN -- vpnname=x server=y $f | $H build --msgtype 1 >/dev/null 2>&1; (( $? == 2 )) && ok "struct IKEv2 nao tem ${f%%=*}: recusado" || ko "${f%%=*} aceite"
done
print -rN -- vpnname=$S64 server=$S128 | $H build --msgtype 1 >/dev/null 2>&1; (( $? == 2 )) && ok "server com 128 bytes (sem lugar para NUL) recusado" || ko "server longo aceite"
print -rN -- vpnname=x server=y auth_method=-1 | $H build --msgtype 1 >/dev/null 2>&1; (( $? == 2 )) && ok "inteiro invalido recusado" || ko "inteiro invalido aceite"
print -rN -- vpnname=x | $H build --msgtype 1 >/dev/null 2>&1; (( $? == 2 )) && ok "server obrigatorio" || ko "sem server aceite"
print -rN -- 'Chave=1' | $H build --msgtype 1 >/dev/null 2>&1; (( $? != 0 )) && ok "auxiliar recusa chave invalida" || ko "chave invalida aceite"
print -rN -- vpnname=x server=y | $H build >/dev/null 2>&1;            (( $? != 0 )) && ok "auxiliar exige --msgtype" || ko "sem msgtype aceite"
print -n "curto" | $H parse >/dev/null 2>&1;    (( $? != 0 )) && ok "parse recusa mensagem curta" || ko "parse curta"
head -c 1238 $T/m.bin | $H parse >/dev/null 2>&1; (( $? == 1 )) && ok "parse recusa os 1238 B do sec. 6 (nao le alem do fim)" || ko "parse aceitou 1238 B"

print "== D1: integridade do auxiliar em cache"
cfg "$FC"; reset_fake
SUM=$(shasum -a 256 $here/../libexec/fct-msg.swift | cut -c1-16)
C1=$T/cache-d1; mkdir -m 700 $C1
print -r -- $'#!/bin/sh\ntouch '"$T"$'/plantado-correu\nexit 0' > $C1/fct-msg-$SUM; chmod 700 $C1/fct-msg-$SUM
VPN_CLI_CACHE=$C1 expect "binario plantado sem manifesto: recompila, nao executa" 11 $VPN up
[[ ! -e $T/plantado-correu ]] && ok "o binario plantado nao correu" || ko "o binario plantado correu"
contains "aviso de cache que does not match" "does not match"
[[ "$(head -c 4 $C1/fct-msg-$SUM | xxd -p)" == (cffaedfe|cafebabe) ]] && ok "substituido por um Mach-O compilado" || ko "nao foi substituido"
[[ "$(cat $C1/fct-msg-$SUM.sha256)" == "$(shasum -a 256 $C1/fct-msg-$SUM | cut -d' ' -f1)" ]] && ok "manifesto SHA-256 escrito" || ko "manifesto"
# Script plantado com um manifesto forjado que confere com ele: recusado por nao ser Mach-O.
print -r -- $'#!/bin/sh\ntouch '"$T"$'/plantado-correu\nexit 0' >| $C1/fct-msg-$SUM; chmod 700 $C1/fct-msg-$SUM
shasum -a 256 $C1/fct-msg-$SUM | cut -d' ' -f1 >| $C1/fct-msg-$SUM.sha256
VPN_CLI_CACHE=$C1 expect "script com manifesto forjado: recompila" 11 $VPN up -q
[[ ! -e $T/plantado-correu ]] && ok "script com manifesto forjado nao correu" || ko "script com manifesto forjado correu"
# Binario valido mas adulterado (1 byte a mais): o SHA-256 deixa de conferir.
print -n x >> $C1/fct-msg-$SUM
VPN_CLI_CACHE=$C1 expect "binario adulterado: recompila" 11 $VPN up -q
[[ "$(cat $C1/fct-msg-$SUM.sha256)" == "$(shasum -a 256 $C1/fct-msg-$SUM | cut -d' ' -f1)" ]] && ok "binario adulterado substituido" || ko "binario adulterado ficou"
chmod 770 $C1/fct-msg-$SUM
VPN_CLI_CACHE=$C1 expect "binario com escrita de grupo: recompila" 11 $VPN up -q
[[ "$(stat -f %Lp $C1/fct-msg-$SUM)" == 700 ]] && ok "binario recompilado com modo 700" || ko "modo $(stat -f %Lp $C1/fct-msg-$SUM)"
chmod 777 $C1
VPN_CLI_CACHE=$C1 expect "cache 777 recusada -> 8" 8 $VPN up; contains "mensagem insecure cache" "insecure cache"
chmod 700 $C1; ln -s $C1 $T/cache-link
VPN_CLI_CACHE=$T/cache-link expect "cache por link recusada -> 8" 8 $VPN up
C2=$T/cache-nova; VPN_CLI_CACHE=$C2 expect "cache nova criada" 11 $VPN up -q
[[ "$(stat -f %Lp $C2)" == 700 ]] && ok "cache nova com modo 700" || ko "cache nova com modo $(stat -f %Lp $C2)"

print "== D7: falha do swiftc -> 8"
mkdir -p $T/badswift; print -r -- $'#!/bin/sh\nexit 1' > $T/badswift/swiftc; chmod 755 $T/badswift/swiftc
PATH=$T/badswift:$PATH VPN_CLI_CACHE=$T/cache-d7 expect "swiftc falha -> 8" 8 $VPN up
contains "mensagem da compilacao" "compilation of"
PATH=$T/badswift:$PATH VPN_CLI_CACHE=$T/cache-d7 expect "swiftc falha (down) -> 8" 8 $VPN down -q
leftover=($T/cache-d7/*(DN)); (( ${#leftover} == 0 )) && ok "cache sem restos apos falha" || ko "ficou lixo na cache apos falha" "${(F)leftover}"

print "== D2: campos so por stdin, nunca em argv"
# Copia do vpn com fct_exec a gravar argv e stdin antes de chamar o auxiliar real.
mkdir -p $T/root/bin; ln -s ${here:h}/libexec $T/root/libexec   # VPN_CLI_ROOT = ${0:A:h:h}
X2=$T/root/bin/vpn
python3 -I - "$VPN" "$X2" "$T" <<'PY2'
import sys
src, dst, t = sys.argv[1:4]
s = open(src).read()
old = 'fct_exec() { "$FCT_HELPER_BIN" "$@" }'
assert s.count(old) == 1
new = ('fct_exec() { print -r -- "ARGV: $*" >> %s/argv.log; '
       'if [[ "$1" == build ]]; then tee -a %s/stdin.log | "$FCT_HELPER_BIN" "$@"; else "$FCT_HELPER_BIN" "$@"; fi }') % (t, t)
open(dst, "w").write(s.replace(old, new))
PY2
chmod +x $X2; : > $T/argv.log; : > $T/stdin.log
expect "copia com fct_exec gravador: up" 11 $X2 up -q
expect "copia com fct_exec gravador: down" 11 $X2 down -q
grep -q '^ARGV: build' $T/argv.log && ok "o auxiliar foi chamado (build)" || ko "gravador nao registou" "$(cat $T/argv.log)"
! grep -qE 'password|user=|<REDACTED>|vpnname=|server=' $T/argv.log && ok "argv sem campos nem segredos" || ko "campos em argv" "$(cat $T/argv.log)"
tr '\0' '\n' < $T/stdin.log | grep -qx "password=x" && ok "password (marcador) segue por stdin (NUL)" || ko "password nao veio por stdin"
grep -qE 'fct_exec build .*fields' $VPN && ko "fct_exec build com campos em argv" || ok "codigo: build sem campos em argv"
# Prova com ps: auxiliar a espera de stdin; o segredo ainda nao entrou e nunca entra em argv.
mkfifo $T/fifo
$H build --msgtype 1 --request-id 3 < $T/fifo > $T/ps.bin &
HP=$!
sleep 0.3
ARGS=$(ps -o args= -p $HP 2>/dev/null)
[[ -n "$ARGS" && "$ARGS" != *S3gr3d0* && "$ARGS" != *password* ]] && ok "ps: argv do auxiliar sem segredo ($ARGS)" || ko "ps mostra segredo ou nao viu o processo" "$ARGS"
print -rN -- 'password=S3gr3d0Z' vpnname=x server=y > $T/fifo; wait $HP
OUT=$($H parse < $T/ps.bin); contains "o segredo chegou por stdin" '"password":"S3gr3d0Z"'
print -rN -- x | $H build --msgtype 1 >/dev/null 2>&1; (( $? != 0 )) && ok "stdin sem '=' recusado" || ko "stdin invalido aceite"
$H build --msgtype 1 password=x < /dev/null >/dev/null 2>&1; (( $? == 2 )) && ok "auxiliar recusa campos em argv" || ko "campo em argv aceite"

print "== D3: request_id cabe em int64"
VPN_CLI_REQUEST_ID=9223372036854775807 expect "request_id = 2^63-1 aceite" 11 $VPN up
contains "request_id maximo no cabecalho" '"request_id":9223372036854775807'
VPN_CLI_REQUEST_ID=9223372036854775808 expect "request_id = 2^63 recusado (sem abortar)" 3 $VPN up
VPN_CLI_REQUEST_ID=18446744073709551615 expect "request_id = 2^64-1 recusado (sem abortar)" 3 $VPN up
not_contains "sem crash do auxiliar" "nao se le de volta"
VPN_CLI_REQUEST_ID=abc expect "request_id nao numerico recusado" 3 $VPN up
VPN_CLI_REQUEST_ID=000 expect "request_id com zeros a esquerda" 11 $VPN up; contains "request_id 0" '"request_id":0,'
print -rN -- vpnname=x server=y | $H build --msgtype 1 --request-id 9223372036854775808 >/dev/null 2>&1
(( $? == 2 )) && ok "auxiliar recusa --request-id >= 2^63" || ko "auxiliar aceitou >= 2^63"
python3 -I -c 'import sys; d=bytearray(open(sys.argv[1],"rb").read()); d[12:20]=b"\xff"*8; sys.stdout.buffer.write(d)' $T/m.bin > $T/m-rid.bin
OUT=$($H parse < $T/m-rid.bin 2>&1); rc=$?
(( rc == 0 )) && ok "parse de request_id 2^64-1 nao aborta" || ko "parse abortou (rc $rc)" "$OUT"
contains "parse mostra 2^64-1" '"request_id":18446744073709551615'
unset VPN_CLI_REQUEST_ID
OUT=$($VPN up 2>&1); r1=$(print -r -- "$OUT" | sed -n 's/.*"request_id":\([0-9]*\),.*/\1/p')
OUT=$($VPN up 2>&1); r2=$(print -r -- "$OUT" | sed -n 's/.*"request_id":\([0-9]*\),.*/\1/p')
[[ -n "$r1" && -n "$r2" && "$r1" != "$r2" ]] && (( ${#r1} <= 19 )) && ok "request_id por omissao muda e cabe em int64 ($r1, $r2)" || ko "request_id por omissao" "$r1 $r2"
export VPN_CLI_REQUEST_ID=7

print "== D4: utilizador da rede nunca em claro"
cfg "$FC"; reset_fake; : > $VPN_CLI_LOG
all=""
for c in "up" "down" "status" "status --json" "config" "fcprofile show"; do
  OUT=$($VPN ${=c} 2>&1); all+="$OUT"
  not_contains "sem utilizador em '$c'" "utilizador.teste"
done
[[ "$all" == *"FORTICLIENT_USER=<REDACTED>"* ]] && ok "config: FORTICLIENT_USER=<REDACTED>" || ko "config sem redacao"
[[ "$all" == *"<string>&lt;REDACTED&gt;</string>"* ]] && ok "fcprofile show: user redigido" || ko "fcprofile show sem redacao"
! grep -q "utilizador.teste" $VPN_CLI_LOG && ok "utilizador fora do log" || ko "utilizador no log"
cfg "$FC"$'\nFORTICLIENT_USER=x"y'; expect "utilizador invalido recusado sem eco" 3 $VPN status; not_contains "sem eco" 'x"y'
emails=$(grep -rhoE '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[a-z]{2,}' $here/../docs $here/../README.md $here/../config.example | grep -vE '@(vpn\.)?example\.(com|org)$' | sort -u)
[[ -z "$emails" ]] && ok "docs sem enderecos/utilizadores reais" || ko "docs com enderecos reais" "$emails"
! grep -rqiE '^\s*FORTICLIENT_USER=[^<#[:space:]]' $here/../docs $here/../README.md $here/../config.example && ok "docs sem FORTICLIENT_USER preenchido" || ko "FORTICLIENT_USER preenchido nos docs"

print "== D5/D6: estado e aviso so para o tunel deste perfil"
UTUN218=$'utun9: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\n\tinet 10.0.3.4 --> 10.0.3.4 netmask 0xffffffff'
UTUN99=$'utun7: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\n\tinet 10.99.0.5 --> 10.99.0.5 netmask 0xffffffff'
cfg "$FC"
reset_fake; fake ifconfig_extra "$UTUN218"
expect "D5: tunel do perfil -> ligado" 0 $VPN status
not_contains "D5: sem aviso de two active tunnels" "two active tunnels"
contains "D5: identifica o tunel comthis backend's" "this backend's"
contains "D6: mostra a interface do perfil" "tunnel:      utun9 10.0.3.4"
reset_fake; print "501 /Library/Application Support/Fortinet/FortiClient/bin/iked" > $FAKE_DIR/procs
expect "D6: so iked (outro perfil) -> desligado" 4 $VPN status
contains "D6: tunel from another profile" "from another profile"
not_contains "D6: sem aviso de two active tunnels" "two active tunnels"
reset_fake Disconnected Connected
expect "D6: so servico NE (outro perfil) -> desligado" 4 $VPN status -q
reset_fake; fake ifconfig_extra "$UTUN99"
expect "D6: utun fora da faixa -> desligado" 4 $VPN status -q
cfg "$FC"$'\nFORTICLIENT_TUNNEL_NET=10.99.0.0/16'
expect "D6: faixa configurada -> ligado" 0 $VPN status -q
cfg "$FC"$'\nFORTICLIENT_TUNNEL_NET=10.99.0.0'; expect "D6: faixa invalida -> 3" 3 $VPN status
# (o aviso de "two active tunnels" quando o backend nao e o dono do tunel FortiClient
#  e testado na seccao do backend 'demo', ja que o forticlient e dono do seu tunel.)
cfg "$FC"; reset_fake

print "== D8: FORTICLIENT_P12PATH sem path traversal"
for bad in /tmp/../etc/x.p12 /a/./b.p12 /a/.. //a.p12 /a//b.p12 /a/b/ /a/b/.; do
  cfg "$FC"$'\nFORTICLIENT_P12PATH='"$bad"; expect "P12PATH '$bad' recusado" 3 $VPN status
done
cfg "$FC"$'\nFORTICLIENT_P12PATH=/Users/x/certs/cliente..v2.p12'; expect "P12PATH com '..' no nome aceite" 4 $VPN status -q
print -n p12 > $T/c.p12; chmod 644 $T/c.p12
cfg "$FC"$'\nFORTICLIENT_MODE=real\nFORTICLIENT_P12PATH='"$T"$'/c.p12'
expect "modo real: p12 legivel por outros -> 3" 3 realx $VPN up; contains "mensagem p12" "it must be 600 or 400"
chmod 600 $T/c.p12; expect "modo real: p12 600 passa a verificacao (sem socket -> 8)" 8 realx $VPN up
ln -s $T/c.p12 $T/c-link.p12
cfg "$FC"$'\nFORTICLIENT_MODE=real\nFORTICLIENT_P12PATH='"$T"$'/c-link.p12'; expect "modo real: p12 por link -> 3" 3 realx $VPN up

print "== D9: modo real sem FortiClient"
cfg "$FC"$'\nFORTICLIENT_MODE=real'
VPN_CLI_FCT_HOME=$T/nao-existe expect "real sem FortiClient: up -> 8" 8 realx $VPN up
contains "mensagem" "FortiClient not found"
VPN_CLI_FCT_HOME=$T/nao-existe expect "real sem FortiClient: down -> 8" 8 realx $VPN down
VPN_CLI_FCT_HOME=$T/nao-existe expect "real sem FortiClient: status -> 8" 8 realx $VPN status
cfg "$FC"; VPN_CLI_FCT_HOME=$T/nao-existe expect "dry-run sem FortiClient: up -> 8" 8 $VPN up

print "== fcprofile (plist do importvpn, so geracao)"
cfg "$FC"
expect "fcprofile show"               0 $VPN fcprofile show
print -r -- "$OUT" > $T/profile.plist
plutil -lint $T/profile.plist >/dev/null && ok "plist valido (plutil -lint)" || ko "plist invalido" "$OUT"
contains "porta SAML"               "<key>ike_saml_port</key>"
contains "TODO estrutura"           "top-level structure to be confirmed"
not_contains "sem preshared_key"    "preshared_key"
not_contains "sem password"         "<key>password</key>"
expect "fcprofile apply recusado"     9 $VPN fcprofile apply
expect "fcprofile subcomando invalido" 2 $VPN fcprofile xpto
# (um backend que nao e o forticlient nao tem o subcomando fcprofile: testado
#  na seccao do backend 'demo'.)

print "== guarda de tamanho: nunca um pacote curto (sec. 11.5)"
# Copias do vpn em $T/root/bin (o libexec real por link). mkcopy <nome> <python: s = ...>
mkcopy() {
  local dst=$T/root/bin/$1
  python3 -I - "$VPN" "$dst" "$2" <<'PYC'
import sys
src, dst, code = sys.argv[1:4]
s = open(src).read()
def rep(old, new, count=1):
    global s
    assert s.count(old) >= 1, old
    s = s.replace(old, new, count)
exec(code)
open(dst, "w").write(s)
PYC
  chmod +x $dst
}
# fct_exec build com a saida cortada/alterada (FCT_MANGLE: comando de filtro).
MANGLE=$'rep(\'fct_exec() { "$FCT_HELPER_BIN" "$@" }\', \'fct_exec() { if [[ "$1" == build ]]; then "$FCT_HELPER_BIN" "$@" | eval "$FCT_MANGLE"; else "$FCT_HELPER_BIN" "$@"; fi }\')'
mkcopy vpn-short "$MANGLE"
XS=$T/root/bin/vpn-short
cfg "$FC"; reset_fake; : > $VPN_CLI_LOG
FCT_MANGLE='head -c 1238' expect "pacote de 1238 B (o do sec. 6) recusado" 1 $XS up
contains "mensagem da guarda" "refused: connect packet with 1238 bytes"
not_contains "nada mostrado como pronto" "[dry-run]"
FCT_MANGLE='head -c 29375' expect "pacote com 29375 B recusado" 1 $XS up -q
FCT_MANGLE='cat; printf x' expect "pacote com 29377 B recusado" 1 $XS up -q
FCT_MANGLE='head -c 0' expect "pacote vazio recusado" 1 $XS down -q
FCT_MANGLE='{ printf "\x00\x10\x00\x00"; tail -c +5; }' expect "comprimento declarado incoerente recusado" 1 $XS up
contains "declared 4096" "declared 4096"
FCT_MANGLE='cat' expect "controlo: pacote intacto passa" 11 $XS up -q
grep -q 'refused: connect packet with 1238 bytes' $VPN_CLI_LOG && ok "recusa registada no log" || ko "recusa fora do log"
# Ponto de envio: copia sem a guarda do dispatch; a guarda de fct_send_real tem
# de travar sozinha, contra o mock (nada chega ao mock).
mkcopy vpn-auth-short 'rep("  fct_assert_sendable \"$msg\" \"$kind\"\n\n  if ! be_forticlient_dry_run", "  :\n\n  if ! be_forticlient_dry_run"); '"$MANGLE"
grep -c 'fct_assert_sendable "$msg" "$kind"' $T/root/bin/vpn-auth-short | grep -qx 1 && ok "copia sem a guarda do dispatch (so a do envio)" || ko "copia vpn-auth-short"
cfg "$FC"$'\nFORTICLIENT_MODE=real'; scn action=close tunnel=up; n0=$(mock_n)
FCT_MANGLE='head -c 1238' RSOCK=$MOCK expect "ponto de envio: pacote curto recusado" 1 realx $T/root/bin/vpn-auth-short up -t 2
contains "ponto de envio: guarda" "refused: connect packet with 1238 bytes"
FCT_MANGLE='cat; printf x' RSOCK=$MOCK expect "ponto de envio: pacote longo recusado" 1 realx $T/root/bin/vpn-auth-short up -t 2
FCT_MANGLE='perl -0777 -pe "substr(\$_, 8, 1) = chr(5)"' RSOCK=$MOCK expect "ponto de envio: msgtype trocado recusado" 1 realx $T/root/bin/vpn-auth-short up -t 2
[[ "$(mock_n)" == "$n0" ]] && ok "ponto de envio: nada chegou ao mock" || ko "o mock recebeu $(( $(mock_n) - n0 )) ligacoes"
# Guarda dentro do auxiliar (send), antes do connect: copia que salta as duas
# guardas da shell; o auxiliar recusa sozinho.
mkcopy vpn-noguard 'rep("fct_assert_sendable() {   # hex kind\n", "fct_assert_sendable() {   # hex kind\n  return 0\n"); '"$MANGLE"
FCT_MANGLE='head -c 1238' RSOCK=$MOCK expect "auxiliar send: pacote curto recusado sem as guardas da shell" 1 realx $T/root/bin/vpn-noguard up -t 2
contains "auxiliar send: mensagem" "guard: msgtype 1 packet with 1238 bytes"
[[ "$(mock_n)" == "$n0" ]] && ok "auxiliar send: nada chegou ao mock" || ko "o mock recebeu ligacoes"
FCT_MANGLE='cat' RSOCK=$MOCK expect "ponto de envio: pacote completo chega ao mock e liga (0)" 0 realx $T/root/bin/vpn-auth-short up -q -t 3
command rm -f $FAKE_DIR/ifconfig_extra

print "== 0.7.0: valores do perfil (sec. 12.1), xauth A/B, DISCONNECT de 148 B (sec. 12.3)"
# Verificador independente (tests/pktchk.py): offsets e valores das tabelas de
# docs/re-fctctld.md sec. 11.2/12.1/12.3/13, comparados com TODO o pacote (fora
# do request_id, offsets 12-19).
PKTCHK=$here/pktchk.py
cfg "$FC"; reset_fake
FCT_MANGLE="tee $T/pkt-a.bin" expect "connect (opcao A) capturado" 11 $XS up -q
python3 -I $PKTCHK $T/pkt-a.bin A >/dev/null 2>&1 && ok "connect A: todos os bytes nos offsets do sec. 13 (resto a zero)" || ko "connect A" "$(python3 -I $PKTCHK $T/pkt-a.bin A 2>&1 | tail -1)"
# sec. 13 (0.8.0): offsets corrigidos, conferidos no layout do auxiliar e no pacote.
LAYOUT=$($H layout)
print -r -- "$LAYOUT" | python3 -I -c '
import json, sys
f = {x["name"]: (x["offset"], x["size"]) for x in json.load(sys.stdin)["fields"]}
want = {"exg_mode": (0x477c, 16), "dh_group": (0x478c, 4), "dh_groups_new": (0x4790, 0x200),
        "proposals": (0x4990, 0x200), "key_life": (0x4b90, 4), "dpd_enabled": (0x4b94, 4),
        "natt_enabled": (0x4b98, 4), "sase_mode_enabled": (0x4b9c, 4), "transport_mode": (0x4ba0, 4),
        "udp_port": (0x4ba4, 4), "tcp_port": (0x4ba8, 4), "xauth_enabled": (0x4bb0, 4),
        "vip_enabled": (0x4bb4, 4), "mode_cfg_enabled": (0x4bbc, 4), "p2_proposals": (0x4fb0, 0x200),
        "p2_dh_group": (0x51b0, 4), "p2_key_life": (0x51d4, 4), "p2_key_life_kbytes": (0x51d8, 4),
        "p2_replay_detection_enabled": (0x51dc, 4), "p2_pfs_enabled": (0x51e0, 4)}
bad = [k for k, v in want.items() if f.get(k) != v]
assert not bad, bad
assert not any(o <= 0x4bac < o + n or o <= 0x4bb8 < o + n for o, n in f.values()), "campo oculto ocupado"
s = sorted(f.values())
assert all(a[0] + a[1] <= b[0] for a, b in zip(s, s[1:])), "sobreposicao"
' 2>&1 && ok "layout: offsets e tamanhos do sec. 13 (proposals 0x4990/0x200, 0x4b90-0x4bbc, fase 2), sem sobreposicao" || ko "layout sec. 13"
python3 -I - $T/pkt-a.bin <<'PYO' && ok "pacote: proposals em 0x4990, dh_groups_new=20 em 0x4790; key_life..mode_cfg em 0x4b90-0x4bbc; fase 2 preenchida; local_id vazio" || ko "pacote sec. 13"
import struct, sys
d = open(sys.argv[1], "rb").read()
u = lambda o: struct.unpack_from("<I", d, o)[0]
assert d[0x4990:0x4990 + 26] == b"AES128|SHA1,AES256|SHA256\0"
assert d[0x4790:0x4990] == b"20" + bytes(0x1fe)              # dh_groups_new = "20" (0.11.0, sec. 20.4a)
assert [u(o) for o in range(0x4b90, 0x4bc0, 4)] == [86400, 1, 1, 0, 0, 4500, 443, 0, 1, 1, 0, 1]
assert d[0x4eac:0x4fb0] == bytes(0x104)                     # local_id + network_id (onde o 0.7.0 escrevia)
assert d[0x4fb0:0x4fb0 + 26] == b"AES128|SHA1,AES256|SHA256\0"
assert (u(0x51b0), u(0x51d4), u(0x51d8), u(0x51dc), u(0x51e0)) == (20, 43200, 5120, 0, 1)
PYO
# O verificador apanha o mapa antigo (0.7.0): um valor no offset errado falha.
python3 -I - $T/pkt-a.bin $T/pkt-old.bin <<'PYM'
import struct, sys
d = bytearray(open(sys.argv[1], "rb").read())
struct.pack_into("<I", d, 0x4f90, 86400)     # key_life no offset do 0.7.0
open(sys.argv[2], "wb").write(d)
PYM
OUTV=$(python3 -I $PKTCHK $T/pkt-old.bin A 2>&1); (( $? == 1 )) && [[ "$OUTV" == *"0x4f91 (local_id)"* ]] \
  && ok "pktchk recusa o key_life no offset do 0.7.0 (dentro de local_id)" || ko "pktchk mutacao" "$OUTV"
# 0.11.0 (sec. 20.4a): o pacote da 0.10.2, com dh_groups_new vazio (=> o fctctld
# poe "5"/MODP_1536 no iked.conf), tem de ser recusado pelo verificador.
python3 -I - $T/pkt-a.bin $T/pkt-dh.bin <<'PYD'
import sys
d = bytearray(open(sys.argv[1], "rb").read())
d[0x4790:0x4792] = b"\0\0"                    # dh_groups_new vazio, como na 0.10.2
open(sys.argv[2], "wb").write(d)
PYD
OUTV=$(python3 -I $PKTCHK $T/pkt-dh.bin A 2>&1); (( $? == 1 )) && [[ "$OUTV" == *"dh_groups_new"* ]] \
  && ok "pktchk recusa o dh_groups_new vazio da 0.10.2 (sec. 20.4a)" || ko "pktchk dh_groups_new" "$OUTV"
cfg "$FC"$'\nFORTICLIENT_XAUTH=no'
expect "opcao B (FORTICLIENT_XAUTH=no) -> 11" 11 $VPN up
contains "connect mostra a opcao B" "xauth:      option B (xauth_enabled=0"
not_contains "opcao B sem user" '"user"'
not_contains "opcao B sem password" '"password"'
FCT_MANGLE="tee $T/pkt-b.bin" expect "connect (opcao B) capturado" 11 $XS up -q
python3 -I $PKTCHK $T/pkt-b.bin B >/dev/null 2>&1 && ok "connect B: xauth_enabled=0, user/password a zero, resto igual" || ko "connect B" "$(python3 -I $PKTCHK $T/pkt-b.bin B 2>&1 | tail -1)"
cfg $'BACKEND=forticlient\nFORTICLIENT_VPNNAME=example-vpn\nFORTICLIENT_SERVER=vpn.example.com\nFORTICLIENT_XAUTH=no'
expect "opcao B sem FORTICLIENT_USER e aceite" 11 $VPN up -q
cfg $'BACKEND=forticlient\nFORTICLIENT_VPNNAME=example-vpn\nFORTICLIENT_SERVER=vpn.example.com'
expect "opcao A (omissao) sem FORTICLIENT_USER: up -> 3" 3 $VPN up; contains "mensagem" "FORTICLIENT_XAUTH=yes requires FORTICLIENT_USER for up"
not_contains "up sem user: nada montado" "[dry-run]"
# Nota do qa (0.7.0): so o up exige o user; status, down e config continuam.
expect "opcao A sem user: status continua (4)" 4 $VPN status
expect "opcao A sem user: down continua (11)" 11 $VPN down -q
expect "opcao A sem user: config continua (0)" 0 $VPN config
cfg $'BACKEND=forticlient\nFORTICLIENT_VPNNAME=example-vpn\nFORTICLIENT_SERVER=vpn.example.com\nFORTICLIENT_MODE=real\nFORTICLIENT_PSK_FROM_KEYCHAIN=no\nFORTICLIENT_PASS_FROM_KEYCHAIN=no'
expect "opcao A sem user, modo real: up -> 3 antes de enviar" 3 realx $VPN up
expect "opcao A sem user, modo real: down nao exige user (0, already disconnected)" 0 realx $VPN down
cfg "$FC"$'\nFORTICLIENT_XAUTH=talvez'; expect "FORTICLIENT_XAUTH invalido -> 3" 3 $VPN status
cfg "$FC"$'\nFORTICLIENT_SAML=no\nFORTICLIENT_SAML_PORT=8443\nFORTICLIENT_EXTERNAL_BROWSER=yes'
expect "SAML/porta/browser do config" 11 $VPN up
contains "ike_saml_port do config" '"ike_saml_port":8443'
contains "external_browser do config" '"external_browser":1'
not_contains "sso_enabled=0 sem SAML" '"sso_enabled"'
cfg "$FC"
FCT_MANGLE="tee $T/pkt-d.bin" expect "disconnect capturado" 11 $XS down -q
python3 -I $PKTCHK $T/pkt-d.bin disconnect >/dev/null 2>&1 && ok "disconnect: 148 B, cabecalho 148/0/5, so o server, resto a zero" || ko "disconnect" "$(python3 -I $PKTCHK $T/pkt-d.bin disconnect 2>&1 | tail -1)"
# Guardas do DISCONNECT e mensagens (nit do qa: 'curto' so quando e curto).
FCT_MANGLE='head -c 147' expect "disconnect com 147 B recusado" 1 $XS down
contains "disconnect curto" "refused: disconnect packet with 147 bytes (declared 148); it must be exactly 148 (too short"
FCT_MANGLE='head -c 20' expect "disconnect so com cabecalho recusado" 1 $XS down -q
FCT_MANGLE='cat; printf x' expect "disconnect com 149 B recusado" 1 $XS down
contains "disconnect grande: tamanho invalido" "with 149 bytes (declared 148); it must be exactly 148 (invalid size)"
FCT_MANGLE='cat; printf x' expect "connect com 29377 B recusado" 1 $XS up
contains "connect grande: tamanho invalido" "(invalid size)"
not_contains "connect grande: nao diz curto" "curto demais"
FCT_MANGLE='perl -0777 -pe "substr(\$_, 8, 1) = chr(1)"' expect "disconnect com msgtype 1 recusado" 1 $XS down
contains "msgtype trocado" "with msgtype 1 (expected 5)"
FCT_MANGLE='cat' expect "controlo: disconnect intacto passa" 11 $XS down -q
cfg "$FC"$'\nFORTICLIENT_MODE=real'
# O down real so envia com o tunel ligado (desligado e "already disconnected", 0).
fake ifconfig_extra $'utun9: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\n\tinet 10.0.3.4 --> 10.0.3.4 netmask 0xffffffff'
scn action=close tunnel=down; n0=$(mock_n)
FCT_MANGLE='head -c 147' RSOCK=$MOCK expect "ponto de envio: disconnect curto recusado" 1 realx $T/root/bin/vpn-auth-short down -t 2
[[ "$(mock_n)" == "$n0" ]] && ok "ponto de envio: disconnect curto nao chegou ao mock" || ko "disconnect curto chegou ao mock"
FCT_MANGLE='cat' RSOCK=$MOCK expect "ponto de envio: disconnect de 148 B chega ao mock e desliga (0)" 0 realx $T/root/bin/vpn-auth-short down -q -t 3
(( $(wc -c < $T/mock-rx.bin) == 148 )) && ok "mock recebeu 148 bytes" || ko "mock recebeu $(wc -c < $T/mock-rx.bin)"
# Auxiliar: DISCONNECT so aceita o server; msgtype desconhecido; parse por msgtype.
print -rN -- server=h vpnname=v | $H build --msgtype 5 >/dev/null 2>&1; (( $? == 2 )) && ok "build 5 recusa vpnname (fora dos 148 B)" || ko "build 5 vpnname"
print -rN -- vpnname=v | $H build --msgtype 5 >/dev/null 2>&1; (( $? == 2 )) && ok "build 5 sem server recusado" || ko "build 5 sem server"
print -rN -- server=h vpnname=v | $H build --msgtype 3 >/dev/null 2>&1; (( $? == 2 )) && ok "build com msgtype 3 recusado" || ko "build msgtype 3"
head -c 147 $T/pkt-d.bin | $H parse >/dev/null 2>&1; (( $? == 1 )) && ok "parse recusa disconnect de 147 B" || ko "parse 147"
perl -0777 -pe 'substr($_, 8, 1) = chr(9)' $T/pkt-d.bin | $H parse >/dev/null 2>&1; (( $? == 1 )) && ok "parse recusa msgtype desconhecido" || ko "parse msgtype 9"
$H parse < $T/pkt-d.bin | grep -q '"size_ok":true' && ok "parse: disconnect de 148 B com size_ok" || ko "parse disconnect"
$H layout | grep -q '"disconnect_size":148,' && ok "layout com disconnect_size 148" || ko "layout disconnect_size"
cfg "$FC"; reset_fake

print "== 0.18.0 (#14): protocolo IKE/IPsec configuravel por perfil"
# Base minima (dry-run, sem Keychain, opcao B). Sobre ela injetam-se chaves ms.
FC14=$'BACKEND=forticlient\nFORTICLIENT_VPNNAME=acme\nFORTICLIENT_SERVER=vpn.acme.example\nFORTICLIENT_SAML=no\nFORTICLIENT_XAUTH=no\nFORTICLIENT_PSK_FROM_KEYCHAIN=no\nFORTICLIENT_PASS_FROM_KEYCHAIN=no'
# --- Validacao de formato das novas chaves (die EX_CONFIG = 3) ---
cfg "$FC14"$'\nFORTICLIENT_IKE_VERSION=3'
expect "IKE version invalida -> 3" 3 $VPN status; contains "msg IKE version" "invalid FORTICLIENT_IKE_VERSION"
cfg "$FC14"$'\nFORTICLIENT_IKE_MODE=turbo'
expect "modo IKE invalido -> 3" 3 $VPN status; contains "msg modo" "invalid FORTICLIENT_IKE_MODE (main or aggressive)"
cfg "$FC14"$'\nFORTICLIENT_ADDR_MODE=manual'
expect "manual sem IP -> 3" 3 $VPN status; contains "msg manual" "FORTICLIENT_ADDR_MODE=manual requires FORTICLIENT_ADDR_IP"
cfg "$FC14"$'\nFORTICLIENT_ADDR_IP=10.0.0.9'
expect "ADDR_IP em mode-config -> 3" 3 $VPN status; contains "msg addr em mode-config" "are only used with FORTICLIENT_ADDR_MODE=manual"
cfg "$FC14"$'\nFORTICLIENT_P1_PROPOSALS=AES128-SHA1'
expect "proposals sem | -> 3" 3 $VPN status; contains "msg proposals" "invalid FORTICLIENT_P1_PROPOSALS"
cfg "$FC14"$'\nFORTICLIENT_P1_DHGROUP=99'
expect "DH group fora da faixa -> 3" 3 $VPN status; contains "msg dhgroup" "invalid FORTICLIENT_P1_DHGROUP"
cfg "$FC14"$'\nFORTICLIENT_P2_DHGROUP=20,14'
expect "DH group fase 2 nao aceita lista -> 3" 3 $VPN status; contains "msg p2 dhgroup" "invalid FORTICLIENT_P2_DHGROUP"
cfg "$FC14"$'\nFORTICLIENT_P1_LIFETIME=10'
expect "key life fase 1 curta -> 3" 3 $VPN status; contains "msg p1 lifetime" "FORTICLIENT_P1_LIFETIME"
cfg "$FC14"$'\nFORTICLIENT_P2_LIFETIME_KB=500'
expect "key life KB fora da faixa -> 3" 3 $VPN status; contains "msg p2 kb" "FORTICLIENT_P2_LIFETIME_KB"
cfg "$FC14"$'\nFORTICLIENT_P1_DPD=talvez'
expect "DPD nao-booleano -> 3" 3 $VPN status; contains "msg dpd" "FORTICLIENT_P1_DPD must be yes or no"
cfg "$FC14"$'\nFORTICLIENT_P1_LOCALID=id com espaco'
expect "local id com espaco -> 3" 3 $VPN status; contains "msg localid" "invalid FORTICLIENT_P1_LOCALID"
cfg "$FC14"$'\nFORTICLIENT_SERVERS=gw1.example, nao valido!'
expect "SERVERS com host invalido -> 3" 3 $VPN status; contains "msg servers" "invalid FORTICLIENT_SERVERS"
# nit do security: uma lista so de separadores e recusada na camada da config.
cfg "$FC14"$'\nFORTICLIENT_SERVERS=,,,'
expect "SERVERS so com virgulas -> 3" 3 $VPN status; contains "msg servers so separadores" "only separators/spaces, no gateway"
cfg "$FC14"$'\nFORTICLIENT_P1_DHGROUP=,,,'
expect "P1_DHGROUP so com virgulas -> 3" 3 $VPN status; contains "msg dhgroup so separadores" "invalid FORTICLIENT_P1_DHGROUP"
cfg "$FC14"$'\nFORTICLIENT_DESCRIPTION=linha1\\nlinha2'
expect "descricao de uma linha" 4 $VPN status   # \\n literal (backslash-n), nao quebra: valido
# --- Default inalterado: um perfil sem as chaves novas monta o mesmo pacote ---
# (ja coberto por FIELDS_A/pktchk A acima; aqui so confirmamos que as chaves
# existem no scaffold e no config efetivo.)
cfg "$FC"
expect "config efetivo lista as chaves novas" 0 $VPN config
contains "config: IKE_MODE" "FORTICLIENT_IKE_MODE=aggressive"
contains "config: P1_PROPOSALS" "FORTICLIENT_P1_PROPOSALS=AES128|SHA1,AES256|SHA256"
contains "config: P2_PFS" "FORTICLIENT_P2_PFS=yes"
contains "config: SERVERS" "FORTICLIENT_SERVERS="
contains "config: DESCRIPTION" "FORTICLIENT_DESCRIPTION="
# --- Combo alternativo monta um CONNECT com os valores novos ---
FC14ALT=$FC14$'\nFORTICLIENT_IKE_VERSION=1\nFORTICLIENT_IKE_MODE=main\nFORTICLIENT_P1_PROPOSALS=AES256|SHA256\nFORTICLIENT_P1_DHGROUP=14 5\nFORTICLIENT_P1_LIFETIME=28800\nFORTICLIENT_P1_DPD=no\nFORTICLIENT_P1_NATT=yes\nFORTICLIENT_P1_LOCALID=acme-client@acme.example\nFORTICLIENT_P2_PROPOSALS=AES256|SHA256\nFORTICLIENT_P2_DHGROUP=14\nFORTICLIENT_P2_LIFETIME_SEC=3600\nFORTICLIENT_P2_LIFETIME_KB=0\nFORTICLIENT_P2_PFS=no\nFORTICLIENT_ADDR_MODE=manual\nFORTICLIENT_ADDR_IP=10.9.0.5\nFORTICLIENT_ADDR_MASK=255.255.255.0'
cfg "$FC14ALT"; reset_fake
expect "combo alternativo: up simulado -> 11" 11 $VPN up -q
FCT_MANGLE="tee $T/pkt-alt.bin" expect "combo alternativo capturado" 11 $XS up -q
python3 -I - $T/pkt-alt.bin <<'PYALT' && ok "combo alternativo: todos os campos novos nos offsets do sec. 13 (ike v1, main, DH14, keylife, local_id, remote_net_addr)" || ko "combo alternativo sec. 13"
import struct, sys
d = open(sys.argv[1], "rb").read()
u = lambda o: struct.unpack_from("<I", d, o)[0]
z = lambda o, n: d[o:o+n].split(b"\0", 1)[0].decode()
assert u(0x4764) == 1, ("ike_version", u(0x4764))           # 0x4764 ike_version
assert z(0x477c, 16) == "main", z(0x477c, 16)               # 0x477c exg_mode
assert u(0x478c) == 14, u(0x478c)                           # 0x478c dh_group (primeiro da lista)
assert z(0x4790, 0x200) == "14 5", z(0x4790, 0x200)         # 0x4790 dh_groups_new = lista
assert z(0x4990, 0x200) == "AES256|SHA256"                  # 0x4990 proposals fase 1
assert u(0x4b90) == 28800, u(0x4b90)                        # 0x4b90 key_life
assert u(0x4b94) == 0 and u(0x4b98) == 1                    # dpd=0, natt=1
assert u(0x4bbc) == 0                                       # 0x4bbc mode_cfg_enabled=0 (manual)
assert z(0x4bcc, 0x200) == "10.9.0.5 255.255.255.0"         # 0x4bcc remote_net_addr (manual)
assert z(0x4eac, 0x100) == "acme-client@acme.example"       # 0x4eac local_id
assert z(0x4fb0, 0x200) == "AES256|SHA256"                  # fase 2 proposals
assert u(0x51b0) == 14 and u(0x51d4) == 3600 and u(0x51d8) == 0  # p2 dh/keylife/kb
assert u(0x51e0) == 0                                       # p2_pfs_enabled=0
PYALT
expect "combo alternativo: resumo dry-run detalhado -> 11" 11 $VPN up   # sem -q: imprime o resumo
contains "dry-run mostra ike v1/main" "ike:        v1 mode main"
contains "dry-run mostra phase1" "phase1:     AES256|SHA256; DH 14 5"
contains "dry-run mostra phase2 e PFS" "PFS no"
contains "dry-run mostra enderecamento manual" "address assignment manual (10.9.0.5 255.255.255.0)"
# --- Multiplos gateways: lista ordenada, sem repetidos, visivel no dry-run ---
cfg "$FC14"$'\nFORTICLIENT_SERVERS=gw2.example, gw3.example gw2.example'
reset_fake
expect "gateways: up simulado -> 11" 11 $VPN up   # sem -q: imprime a linha gateways:
contains "dry-run: failover ordenado e deduplicado" "gateways:   3 (failover in order): vpn.acme.example, gw2.example, gw3.example; this packet uses vpn.acme.example"
# (A descricao em 'profile list' e testada na seccao de perfis nomeados, abaixo.)
cfg "$FC"; reset_fake

print "== 0.9.0: envio real, so contra o mock (nunca o socket real)"
# Resposta simulada: rep <msgtype> int <codigo> | rep <msgtype> txt <texto> | rep <msgtype> raw <hex do corpo>
rep() {
  python3 -I -c '
import struct, sys
mt, kind, v = int(sys.argv[1]), sys.argv[2], sys.argv[3]
body = struct.pack("<i", int(v)) if kind == "int" else (v.encode() + b"\0" if kind == "txt" else bytes.fromhex(v))
print((struct.pack("<IIIII", 20 + len(body), 0, mt, 0, 0) + body).hex())' "$@"
}
U=utilizador.teste@example.com
reset_fake; cfg "$FC"$'\nFORTICLIENT_MODE=real\nFORTICLIENT_REPLY_TIMEOUT=1'; : > $VPN_CLI_LOG
n0=$(mock_n)
scn action=close tunnel=up
RSOCK=$MOCK expect "real A: up contra o mock, sem resposta, tunel aparece -> 0" 0 realx $VPN up -t 3
contains "real A: entregue sem resposta" "connect request delivered to fctctld (no reply: eof)"
contains "real A: ligado" "connected"
python3 -I $PKTCHK $T/mock-rx.bin A --user $U >/dev/null 2>&1 && ok "real A: bytes recebidos = pacote do sec. 13 com o utilizador real" || ko "real A" "$(python3 -I $PKTCHK $T/mock-rx.bin A --user $U 2>&1)"
python3 -I $PKTCHK $T/mock-rx.bin A >/dev/null 2>&1 && ko "real A: o user saiu redigido no envio real" || ok "real A: o user enviado nao e o marcador <REDACTED>"
not_contains "real A: user fora do ecra" "$U"
! grep -q "$U" $VPN_CLI_LOG && ok "real A: user fora do log (D4)" || ko "real A: user no log"
! grep -q 'real: .*sha256' $VPN_CLI_LOG && ok "real: o log nao tem SHA-256 do pacote (o user seria adivinhavel)" || ko "sha256 no log real"
grep -q 'real: connect msgtype=1 bytes=29376 rc=0 reply: none (eof)' $VPN_CLI_LOG && ok "real: log com tamanho e resposta" || ko "log real" "$(tail -3 $VPN_CLI_LOG)"
expect "real: ja ligado -> 0 sem novo envio" 0 realx $VPN up -q; [[ "$(mock_n)" == $(( n0 + 1 )) ]] && ok "real: ja ligado nao enviou" || ko "envio a mais"
scn action=close tunnel=down
RSOCK=$MOCK expect "real: down contra o mock, tunel desaparece -> 0" 0 realx $VPN down -t 3
python3 -I $PKTCHK $T/mock-rx.bin disconnect >/dev/null 2>&1 && ok "real: DISCONNECT recebido = 148 B do sec. 12.3" || ko "real disconnect" "$(python3 -I $PKTCHK $T/mock-rx.bin disconnect 2>&1)"
cfg "$FC"$'\nFORTICLIENT_MODE=real\nFORTICLIENT_XAUTH=no'; scn action=close tunnel=up
RSOCK=$MOCK expect "real B: up -> 0" 0 realx $VPN up -q -t 3
python3 -I $PKTCHK $T/mock-rx.bin B >/dev/null 2>&1 && ok "real B: bytes recebidos = opcao B (sem user nem password)" || ko "real B" "$(python3 -I $PKTCHK $T/mock-rx.bin B 2>&1)"
reset_fake
# Failover real (0.18.0, #14): com FORTICLIENT_SERVERS, o connect ITERA os
# gateways. Cenario sem tunel: os dois falham -> o mock recebe 2 CONNECTs (um por
# gateway) e o ultimo usa o 2.o gateway (prova a iteracao, nao so a exibicao).
cfg "$FC"$'\nFORTICLIENT_MODE=real\nFORTICLIENT_XAUTH=no\nFORTICLIENT_SERVERS=gw2.example.net'
scn action=close tunnel=none; n0=$(mock_n)
RSOCK=$MOCK expect "failover: gw1 e gw2 sem tunel -> 5" 5 realx $VPN up -t 2
[[ "$(mock_n)" == $(( n0 + 2 )) ]] && ok "failover: 2 CONNECTs enviados (um por gateway)" || ko "failover: $(mock_n) CONNECTs (esperado $(( n0 + 2 )))"
contains "failover: avisou que itrying the next one" "trying the next one"
contains "failover: erro final cita o ultimo de 2 gateways" "(last of 2 gateways)"
python3 -I - $T/mock-rx.bin <<'PYFO' && ok "failover: o ultimo CONNECT usou o 2.o gateway (gw2.example.net)" || ko "failover: server do ultimo pacote"
import sys
d = open(sys.argv[1], "rb").read()
s = d[0x14:0x14+128].split(b"\0", 1)[0].decode()
assert s == "gw2.example.net", s
PYFO
# Sucesso no 1.o gateway: nao chega a tentar o 2.o (so 1 CONNECT).
scn action=close tunnel=up; n0=$(mock_n)
RSOCK=$MOCK expect "failover: 1.o gateway liga -> 0" 0 realx $VPN up -q -t 3
[[ "$(mock_n)" == $(( n0 + 1 )) ]] && ok "failover: 1.o gateway liga, 2.o nem e tentado (1 CONNECT)" || ko "failover: $(mock_n) CONNECTs (esperado $(( n0 + 1 )))"
scn action=close tunnel=down; RSOCK=$MOCK realx $VPN down -q -t 3 >/dev/null 2>&1
reset_fake
# Mapeamento da resposta (provisorio, sec. 9.5).
cfg "$FC"$'\nFORTICLIENT_MODE=real\nFORTICLIENT_REPLY_TIMEOUT=1'
scn reply=$(rep 1 int -15) tunnel=none
RSOCK=$MOCK expect "resposta -15 ao connect -> 3 (credenciais)" 3 realx $VPN up -t 3; contains "mensagem -15" "fctctld asked for credentials (code -15)"
scn reply=$(rep 1 int -3) tunnel=none
RSOCK=$MOCK expect "resposta negativa ao connect -> 1" 1 realx $VPN up -t 3; contains "mensagem negativa" "fctctld refused the connect (code -3)"
scn reply=$(rep 1 int 0) tunnel=up
RSOCK=$MOCK expect "resposta 0 ao connect + tunel -> 0" 0 realx $VPN up -t 3; contains "aceite" "connect request accepted by fctctld (code 0)"
reset_fake
scn reply=$(rep 1 txt "Server vpn.example.com can not be resolved") tunnel=none
RSOCK=$MOCK expect "texto de erro ao connect -> 1" 1 realx $VPN up -t 3; contains "texto de erro" "fctctld refused the connect: Server vpn.example.com can not be resolved"
: > $VPN_CLI_LOG
scn reply=$(rep 1 txt "Invalid user $U") tunnel=none
RSOCK=$MOCK expect "texto com o utilizador -> 1" 1 realx $VPN up -t 3; contains "utilizador redigido na resposta" "Invalid user <REDACTED>"
not_contains "resposta sem o utilizador" "$U"
! grep -q "$U" $VPN_CLI_LOG && ok "resposta: utilizador fora do log" || ko "utilizador no log"
scn reply=$(rep 1 txt "Connecting to vpn") tunnel=up
RSOCK=$MOCK expect "texto informativo + tunel -> 0" 0 realx $VPN up -t 3; contains "texto informativo" "fctctld replied to the connect: Connecting to vpn"
reset_fake
scn action=hold hold=3 tunnel=up
RSOCK=$MOCK expect "sem resposta dentro do timeout + tunel -> 0" 0 realx $VPN up -t 4; contains "timeout" "no reply: timeout"
reset_fake
scn action=close tunnel=none
RSOCK=$MOCK expect "sem resposta e sem tunel -> 5 (the attempt may continue)" 5 realx $VPN up -t 2; contains "mensagem de timeout" "the attempt may continue"
scn reply=0500000000000000 tunnel=none
RSOCK=$MOCK expect "resposta com truncated header -> 1" 1 realx $VPN up -t 2; contains "truncado" "truncated header"
scn reply=0800000000000000010000000000000000000000 tunnel=none
RSOCK=$MOCK expect "resposta com comprimento < 20 -> 1" 1 realx $VPN up -t 2; contains "comprimento invalido" "invalid length (8)"
scn reply=2000000000000000010000000000000000000000ffff tunnel=none
RSOCK=$MOCK expect "resposta com truncated body -> 1" 1 realx $VPN up -t 2; contains "truncated body" "truncated body"
fake ifconfig_extra $'utun9: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\n\tinet 10.0.3.4 --> 10.0.3.4 netmask 0xffffffff'
scn reply=$(rep 5 int -1) tunnel=down
RSOCK=$MOCK expect "disconnect com -1 (sem sessao) e tunel em baixo -> 0" 0 realx $VPN down -t 3; contains "aviso -1" "fctctld replied -1 to the disconnect"
reset_fake
# Socket: inexistente, ficheiro normal, e (no caminho por omissao) dono que nao e o root.
print x > $T/nao-e-socket
VPN_CLI_FCT_SOCKET=$T/nao-e-socket expect "socket que e um ficheiro -> 8" 8 $VPN up -t 2
mkcopy vpn-defsock 'rep("readonly FCT_SOCKET=\"${VPN_CLI_FCT_SOCKET:-/var/run/fctvpnctrl.sock}\"", "readonly FCT_SOCKET=\"${VPN_CLI_FCT_SOCKET:-'"$MOCK"'}\"")'
if grep -q "VPN_CLI_FCT_SOCKET:-$MOCK" $T/root/bin/vpn-defsock && ! grep -q 'fctvpnctrl.sock}' $T/root/bin/vpn-defsock; then
  n0=$(mock_n); scn action=close tunnel=up
  expect "socket por omissao que is not owned by root -> 9" 9 env -u VPN_CLI_FCT_SOCKET $T/root/bin/vpn-defsock up -t 2
  contains "mensagem do dono" "is not owned by root"
  [[ "$(mock_n)" == "$n0" ]] && ok "dono errado: nada enviado" || ko "dono errado: enviou"
else
  ko "copia vpn-defsock nao redirecionou o caminho por omissao (teste nao corrido)"
fi
reset_fake
# D2 no envio real: argv do auxiliar gravado e `ps` durante o envio.
mkcopy vpn-rec 'rep("fct_exec() { \"$FCT_HELPER_BIN\" \"$@\" }", "fct_exec() { print -r -- \"ARGV: $*\" >> '"$T"'/argv-real.log; \"$FCT_HELPER_BIN\" \"$@\" }")'
: > $T/argv-real.log; scn action=hold hold=3 tunnel=up
cfg "$FC"$'\nFORTICLIENT_MODE=real\nFORTICLIENT_REPLY_TIMEOUT=2'
VPN_CLI_FCT_SOCKET=$MOCK $T/root/bin/vpn-rec up -q -t 5 >/dev/null 2>&1 &
VP=$!; psout=""
for i in {1..60}; do psout+=$(ps -axww -o args= 2>/dev/null | grep -F 'fct-msg' | grep -v grep); [[ "$psout" == *" send "* ]] && break; sleep 0.05; done
wait $VP; rc=$?
(( rc == 0 )) && ok "D2 real: envio com hold -> 0" || ko "D2 real: rc $rc"
[[ "$psout" == *" send --socket "* ]] && ok "D2 real: auxiliar send visto em ps" || ko "D2 real: send nao apanhado em ps" "$psout"
[[ "$psout" != *"$U"* && "$psout" != *"user="* && "$psout" != *"password="* ]] && ok "D2 real: ps sem utilizador nem campos" || ko "D2 real: ps com campos" "$psout"
grep -q '^ARGV: send --socket ' $T/argv-real.log && ok "D2 real: argv do send so com socket e timeout" || ko "argv send" "$(cat $T/argv-real.log)"
! grep -qE "$U|=" $T/argv-real.log && ok "D2 real: argv sem utilizador nem chave=valor" || ko "D2 real: argv" "$(cat $T/argv-real.log)"
reset_fake
# Auxiliar: o send recusa campos em argv e caminhos relativos.
$H send --socket $MOCK user=x < /dev/null >/dev/null 2>&1; (( $? == 2 )) && ok "send recusa chave=valor em argv" || ko "send argv"
$H send --socket rel.sock < /dev/null >/dev/null 2>&1; (( $? == 2 )) && ok "send recusa caminho relativo" || ko "send relativo"
n0=$(mock_n); head -c 147 $T/pkt-d.bin | $H send --socket $MOCK >/dev/null 2>&1; (( $? == 1 )) && [[ "$(mock_n)" == "$n0" ]] && ok "send: disconnect de 147 B recusado antes do connect" || ko "send 147"
cfg "$FC"$'\nFORTICLIENT_REPLY_TIMEOUT=0'; expect "REPLY_TIMEOUT 0 -> 3" 3 $VPN status
cfg "$FC"; reset_fake

print "== 0.10.0: respostas assincronas no mesmo fd (sec. 16), so contra o mock"
# ev <code> [razao] [extra-int]: mensagem msgtype 6 de 5148 B (corpo 0x1408) como
# as do ipsec_control (sec. 16.1/18.1): code no byte 0; razao (string C) a partir
# do byte 0x4, so ate 0x400; extra: code 3 -> byte 4, code 4 -> byte 0x404.
# Mais adiante no corpo, um marcador que NUNCA pode sair.
ev() {
  python3 -I -c '
import struct, sys
code = int(sys.argv[1]); reason = sys.argv[2] if len(sys.argv) > 2 else ""; extra = int(sys.argv[3]) if len(sys.argv) > 3 else 0
body = bytearray(0x1408); body[0:4] = struct.pack("<i", code)
if code == 3: body[4:8] = struct.pack("<i", extra)
if code == 4: body[0x404:0x408] = struct.pack("<i", extra)
if reason:
    r = reason.encode()[:0x3ff]; body[4:4 + len(r)] = r
body[0x1300:0x1310] = b"MARCADOR-CRU-XYZ"
print((struct.pack("<IIIII", 20 + len(body), 0, 6, 0, 0) + bytes(body)).hex())' "$@"
}
UP=${(U)U}
cfg "$FC"$'\nFORTICLIENT_MODE=real\nFORTICLIENT_REPLY_TIMEOUT=1'; reset_fake; : > $VPN_CLI_LOG
n0=$(mock_n)
scn reply=$(ev 1),$(ev 4 "Ipsec Phase 1 of server vpn.example.com is down: no proposal chosen for $UP (utilizador.teste)" -104) tunnel=none
RSOCK=$MOCK expect "1 -> 4 (p1down) no mesmo fd -> 1" 1 realx $VPN up -t 5
[[ "$(mock_n)" == $(( n0 + 1 )) ]] && ok "p1down: uma so ligacao (as duas mensagens no mesmo fd)" || ko "ligacoes: $(( $(mock_n) - n0 ))"
contains "p1down: razao mostrada" "Phase 1 down (p1down, code 4, detail -104): Ipsec Phase 1 of server vpn.example.com is down: no proposal chosen for <REDACTED> (<REDACTED>)"
grep -q 'replies=2 events=6:1,6:4 end=ok' $VPN_CLI_LOG && ok "p1down: o cliente leu as 2 mensagens (log)" || ko "log p1down" "$(grep 'real: connect' $VPN_CLI_LOG | tail -1)"
grep -q 'real: p1down reason: .*no proposal chosen for <REDACTED>' $VPN_CLI_LOG && ok "p1down: razao redigida no log" || ko "razao no log" "$(tail -3 $VPN_CLI_LOG)"
! grep -qi "utilizador.teste" $VPN_CLI_LOG && ok "p1down: utilizador (qualquer caixa, e a parte local) fora do log" || ko "utilizador no log" "$(grep -i utilizador.teste $VPN_CLI_LOG)"
not_contains "p1down: utilizador em maiusculas fora do ecra" "$UP"
not_contains "p1down: corpo cru nao sai" "MARCADOR-CRU"
! grep -q 'MARCADOR-CRU' $VPN_CLI_LOG && ok "p1down: corpo cru fora do log" || ko "corpo cru no log"

: > $VPN_CLI_LOG
scn reply=$(ev 1),$(ev 8) tunnel=up
RSOCK=$MOCK expect "1 -> 8 (p1up) + tunel -> 0" 0 realx $VPN up -t 5
contains "p1up mostrado" "Phase 1 established (p1up, code 8)"
contains "p1up: ligado" "connected"
grep -q 'replies=2 events=6:1,6:8 end=eof' $VPN_CLI_LOG && ok "p1up: o cliente leu as 2 mensagens e so parou no eof" || ko "log p1up" "$(grep 'real: connect' $VPN_CLI_LOG | tail -1)"
reset_fake

scn reply=$(ev 1),$(ev 8) tunnel=none
RSOCK=$MOCK expect "1 -> 8 mas sem tunel na faixa -> 5" 5 realx $VPN up -t 3

: > $VPN_CLI_LOG
scn reply=$(ev 1) action=hold hold=3 tunnel=none
s0=$SECONDS
RSOCK=$MOCK expect "1 -> nada ate ao timeout -> 5" 5 realx $VPN up -t 2
# Limite largo: o modo real recompila o auxiliar (R1, ~3 s) antes de enviar.
(( SECONDS - s0 <= 8 )) && ok "1 -> nada: o up nao espera 2x o timeout ($(( SECONDS - s0 ))s)" || ko "demorou $(( SECONDS - s0 ))s"
contains "1 -> nada: a negociar" "code 1: negotiating"
grep -q 'replies=1 events=6:1 end=deadline' $VPN_CLI_LOG && ok "1 -> nada: parou no prazo" || ko "log prazo" "$(grep 'real: connect' $VPN_CLI_LOG | tail -1)"

scn reply=$(ev 1) action=close tunnel=up
RSOCK=$MOCK expect "1 -> eof + tunel -> 0 (o estado local decide)" 0 realx $VPN up -t 3
contains "1 -> eof" "no negotiation result (eof)"
reset_fake

LONG="racoon: $(printf 'x%.0s' {1..1500}) fim"
scn reply=$(ev 1),$(ev 6 "$LONG") tunnel=none
RSOCK=$MOCK expect "1 -> 6 (racoon_error) -> 1" 1 realx $VPN up -t 5
contains "racoon: razao mostrada" "racoon/iked reported an error (code 6): racoon: xxx"
r=${OUT#*code 6): }; r=${r%%$'\n'*}; (( ${#r} <= 512 )) && ok "racoon: razao limitada a 512 caracteres (${#r})" || ko "razao com ${#r}"

scn reply=$(ev 1),$(ev 3 "" -105) tunnel=none
RSOCK=$MOCK expect "1 -> 3 (servidor nao resolvido) -> 1" 1 realx $VPN up -t 5
contains "3: motivo -105" "code 3, reason -105: the server was not resolved"
# Sec. 19: timeout de 123 s do fctctld = so code 3 / -104, sem texto.
scn reply=$(ev 1),$(ev 3 "" -104) tunnel=none
RSOCK=$MOCK expect "1 -> 3/-104 (timeout do fctctld) -> 1" 1 realx $VPN up -t 5
contains "3: motivo -104" "code 3, reason -104: Phase 1 down or no response within 123 s"
# p1down explicito seguido do clear (3/-104): para no 4 e mostra a razao dele.
scn reply=$(ev 1),$(ev 4 "phase1 negotiation failed" -1),$(ev 3 "" -104) tunnel=none
RSOCK=$MOCK expect "1 -> 4 -> 3: decide o 4 com a razao" 1 realx $VPN up -t 5
contains "4 antes do 3" "Phase 1 down (p1down, code 4, detail -1): phase1 negotiation failed"
scn reply=$(ev 3 "" -112) tunnel=none
RSOCK=$MOCK expect "3/-112 -> 1" 1 realx $VPN up -t 5
contains "3: motivo -112" "reason -112: invalid internal address"
fake ifconfig_extra $'utun9: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\n\tinet 10.0.3.4 --> 10.0.3.4 netmask 0xffffffff'
scn reply=$(ev 3 "" 0) tunnel=down
RSOCK=$MOCK expect "disconnect com 3/0 (desligada a pedido) -> 0" 0 realx $VPN down -t 3
contains "3/0 no down" "reason 0: disconnected on request"
reset_fake

scn reply=$(ev 4) tunnel=none
RSOCK=$MOCK expect "4 sem razao, logo a 1.a -> 1" 1 realx $VPN up -t 5
contains "4 sem razao" "p1down, code 4, detail 0): no reason in the body"
# Janela de 0x400 (sec. 18.1): sem NUL dentro dela, nao se le para alem dela.
scn reply=$(ev 6 "$(printf 'r%.0s' {1..1100})") tunnel=none
j=$($H send --socket $MOCK --timeout 1 --listen 2 < $T/pkt-d.bin)
[[ "$j" == *'"final_event":"racoon_error"'* && "$j" == *'"final_reason":"rrr'* && "$j" != *MARCADOR* ]] && ok "racoon: razao lida no byte 0x4, so dentro da janela" || ko "janela" "${j[1,200]}"

# 0.14.6 (sec. 36): ao vivo, o tunel caiu ~2 s depois de o fd de controlo fechar. O up
# tem de voltar logo, com 0, e o tunel tem de CONTINUAR de pe ate ao down.
HF=$VPN_CLI_CACHE/fct-hold
hpid() { [[ -f $HF ]] && print -r -- "${$(<$HF)%% *}" }
: > $VPN_CLI_LOG; : > $T/fd-closed; n0=$(mock_n)
scn reply=$(ev 1),$(ev 8),$(ev 2) action=fd tunnel=up
s0=$SECONDS; RSOCK=$MOCK expect "1 -> 8 -> 2 (tunel de pe) -> 0" 0 realx $VPN up -t 60
(( SECONDS - s0 <= 20 )) && ok "2: o up volta logo, sem esperar pelo prazo ($(( SECONDS - s0 ))s de 60)" || ko "2: o up demorou $(( SECONDS - s0 ))s"
contains "2: tunel estabelecido" "tunnel established (code 2)"
not_contains "2: sem aviso de queda" "pode cair"
contains "2: mostra a interface e as rotas do tunel (sem o proprio endereco nem multicast)" "tunnel: utun9 10.0.3.4; 1 routes through it: 10.20/16"
grep -q 'events=6:1,6:8,6:2 end=ok' $VPN_CLI_LOG && ok "2: e decisivo (log)" || ko "log p2up" "$(grep 'real: connect' $VPN_CLI_LOG)"
HP=$(hpid); sleep 2
RSOCK=$MOCK expect "o tunel continua de pe depois de o up sair" 0 realx $VPN status
contains "status mostra o processo que segura o fd" "held by process $HP"
[[ ! -s $T/fd-closed ]] && ok "o fd de controlo continua aberto" || ko "o fd fechou"
[[ "$(mock_n)" == $(( n0 + 1 )) ]] && ok "o processo usa o mesmo socket (uma so ligacao)" || ko "ligacoes: $(( $(mock_n) - n0 ))"
[[ "$(command ps -o command= -p $HP)" == "fct-msg hold" ]] && ok "processo: argv so 'fct-msg hold'" || ko "argv do hold" "$(command ps -o command= -p $HP)"
[[ "$(command ps -E -o command= -p $HP)" != *VPN_CLI* ]] && ok "processo: ambiente vazio" || ko "ambiente do hold"
[[ "$(command ps -o ppid= -p $HP | tr -d ' ')" == 1 && "$(command ps -o tty= -p $HP | tr -d ' ')" == '??' ]] && ok "processo: sem terminal nem pai (sobrevive ao fecho da janela)" || ko "hold preso ao terminal" "$(command ps -o ppid=,tty= -p $HP)"
[[ "$(stat -f %Lp $HF)" == 600 ]] && ok "ficheiro do processo com modo 600" || ko "modo de $HF"
RSOCK=$MOCK expect "up com o tunel ja de pe -> 0, sem novo envio" 0 realx $VPN up -q; [[ "$(mock_n)" == $(( n0 + 1 )) ]] && ok "up repetido nao envia" || ko "up repetido enviou"
scn action=close tunnel=down
TZ=Asia/Tokyo RSOCK=$MOCK expect "0.14.7: noutro fuso o processo continua reconhecido" 0 realx $VPN status; contains "fuso" "held by process $HP"
RSOCK=$MOCK expect "down -> 0" 0 realx $VPN down -t 5
contains "0.14.7: down sem resposta nao parece erro" "disconnect request delivered to FortiClient; confirming"; not_contains "down: sem 'timeout' no ecra" "sem resposta"
! kill -0 $HP 2>/dev/null && [[ ! -e $HF ]] && ok "down: o processo terminou e o ficheiro foi apagado" || ko "down deixou o processo $HP"
for i in {1..20}; do [[ -s $T/fd-closed ]] && break; sleep 0.1; done
[[ -s $T/fd-closed ]] && ok "down: o fd de controlo fechou" || ko "down: fd ainda aberto"
# O disconnect sozinho nao bastar: fechar o fd tambem desliga.
scn reply=$(ev 1),$(ev 2) action=fd tunnel=up; RSOCK=$MOCK expect "2 sem p1up -> 0" 0 realx $VPN up -q -t 30
scn action=close tunnel=none; RSOCK=$MOCK expect "down: se o fctctld ignorar o disconnect, fechar o fd desliga" 0 realx $VPN down -q -t 5
# p1up e depois silencio ate ao prazo, com o tunel de pe: tambem fica seguro.
scn reply=$(ev 1),$(ev 8) action=fd tunnel=up; RSOCK=$MOCK expect "p1up + prazo, com tunel -> 0" 0 realx $VPN up -q -t 2
fake netstat ''; RSOCK=$MOCK expect "tunel sem rotas: aviso, nao falha" 0 realx $VPN up -q; command rm -f $FAKE_DIR/netstat
HP=$(hpid); sleep 1.5; RSOCK=$MOCK expect "p1up + prazo: o tunel continua de pe" 0 realx $VPN status -q
# O fctctld termina a ligacao (code 3) ou fecha: o processo sai sozinho. Um pid alheio nunca e morto.
kill -TERM $HP; sleep 1.2; RSOCK=$MOCK expect "processo morto -> o tunel cai e o status di-lo" 4 realx $VPN status -q
sleep 300 & SL=$!
print -r -- "$SL $(LC_ALL=C TZ=UTC0 command ps -o lstart= -p $SL)" > $HF; chmod 600 $HF
RSOCK=$MOCK expect "down com um pid alheio no ficheiro -> 0" 0 realx $VPN down -q
kill -0 $SL 2>/dev/null && [[ ! -e $HF ]] && ok "um processo que nao e o nosso nunca e morto" || ko "matou um processo alheio"
kill $SL 2>/dev/null; wait $SL 2>/dev/null
scn reply=$(ev 1),$(ev 2),$(ev 3 "" 0) gap=1 action=hold hold=1 tunnel=up
RSOCK=$MOCK expect "ligacao terminada pelo fctctld depois do tunel: up -> 0" 0 realx $VPN up -q -t 30
HP=$(hpid); for i in {1..40}; do kill -0 ${HP:-999999} 2>/dev/null || break; sleep 0.1; done
! kill -0 ${HP:-999999} 2>/dev/null && ok "code 3: o processo sai sozinho" || ko "code 3: o processo ficou"
# 0.14.7: dois `up` em paralelo deixavam dois processos e um so registo (orfao).
reset_fake; n0=$(mock_n); scn reply=$(ev 1),$(ev 8),$(ev 2) gap=1 action=fd tunnel=up
par=(); for k in 1 2; do ( RSOCK=$MOCK realx $VPN up -t 20 > $T/par$k 2>&1; print -r -- $? > $T/par$k.rc ) & par+=($!); done; wait $par
[[ "$(sort -n $T/par1.rc $T/par2.rc | tr '\n' ' ')" == "0 7 " ]] && grep -q "another 'fctvpn up' is already running" $T/par1 $T/par2 && ok "dois up em paralelo: um liga, o outro sai com 7" || ko "up em paralelo" "$(cat $T/par?.rc $T/par1 $T/par2)"
[[ "$(mock_n)" == $(( n0 + 1 )) ]] && ok "dois up em paralelo: um so envio" || ko "envios: $(( $(mock_n) - n0 ))"
HP=$(hpid); [[ "$(holds | grep -vxF -- "${HOLDS0:-nenhum}")" == "$HP" ]] && ok "dois up em paralelo: um so processo, o registado" || ko "processos hold" "$(holds) / $HP"
# O SIGTERM termina-o mesmo que o `up` tenha corrido com o TERM ignorado.
scn action=close tunnel=down; RSOCK=$MOCK expect "down depois do paralelo" 0 realx $VPN down -q

# #1 (0.21.1): o gateway atribui um IP FORA de FORTICLIENT_TUNNEL_NET (perfil com a
# omissao 10.0.0.0/16). Antes: "tunnel established (code 2)" mostrado e o tunel de pe,
# mas o up esperava o prazo todo e saia com 5 ("last state: Disconnected"), e o status
# dizia Disconnected. Agora a interface NOVA (inexistente antes do CONNECT) que aparece
# depois do p2up e reconhecida, registada enquanto a ligacao de controlo vive, e o status
# concorda; o aviso diz como corrigir o perfil.
print "== #1: tunel estabelecido fora de FORTICLIENT_TUNNEL_NET"
TF=$VPN_CLI_CACHE/fct-tunnel
cfg "$FC"$'\nFORTICLIENT_MODE=real\nFORTICLIENT_REPLY_TIMEOUT=1'
reset_fake; : > $VPN_CLI_LOG; scn reply=$(ev 1),$(ev 8),$(ev 2) action=fd tunnel=up addr=172.16.5.9
s0=$SECONDS; RSOCK=$MOCK expect "#1: p2up + tunel fora da faixa -> 0" 0 realx $VPN up -t 60
(( SECONDS - s0 <= 20 )) && ok "#1: o up volta logo, sem esperar o prazo ($(( SECONDS - s0 ))s de 60)" || ko "#1: o up demorou $(( SECONDS - s0 ))s"
contains "#1: p2up mostrado" "tunnel established (code 2)"
contains "#1: ligado" "connected"
not_contains "#1: sem timeout" "did not connect"
contains "#1: aviso: fora da faixa do perfil" "outside FORTICLIENT_TUNNEL_NET (10.0.0.0/16)"
contains "#1: aviso: sugere a faixa" "FORTICLIENT_TUNNEL_NET=172.16.0.0/16"
contains "#1: mostra a interface" "tunnel: utun9 172.16.5.9"
[[ -f $TF && "$(stat -f %Lp $TF)" == 600 && "$(<$TF)" == "utun9 172.16.5.9" ]] && ok "#1: tunel registado (modo 600)" || ko "#1: registo do tunel" "$(ls -l $TF 2>&1; cat $TF 2>&1)"
RSOCK=$MOCK expect "#1: status concorda com o up -> 0" 0 realx $VPN status
contains "#1: status: Connected" "state:       Connected"
contains "#1: status mostra o tunel e a origem" "tunnel:      utun9 172.16.5.9 (outside FORTICLIENT_TUNNEL_NET 10.0.0.0/16"
RSOCK=$MOCK expect "#1: status --json -> 0" 0 realx $VPN status --json
contains "#1: json Connected" '"state":"Connected"'
n0=$(mock_n); RSOCK=$MOCK expect "#1: up repetido: ja ligado -> 0" 0 realx $VPN up -q
[[ "$(mock_n)" == $n0 ]] && ok "#1: up repetido nao envia" || ko "#1: up repetido enviou"
scn action=close tunnel=down; RSOCK=$MOCK expect "#1: down -> 0" 0 realx $VPN down -q -t 5
[[ ! -e $TF ]] && ok "#1: down apaga o registo" || ko "#1: o registo ficou"
RSOCK=$MOCK expect "#1: depois do down o status diz Disconnected" 4 realx $VPN status -q
# Registo sem processo que segure a ligacao (orfao) nunca conta como ligado.
reset_fake; fake ifconfig_extra $'utun9: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\n\tinet 172.16.5.9 --> 172.16.5.9 netmask 0xffffffff'
print -r -- "utun9 172.16.5.9" > $TF; chmod 600 $TF
RSOCK=$MOCK expect "#1: registo orfao (sem processo) -> Disconnected" 4 realx $VPN status -q
command rm -f $TF
# A interface so aparece 3 s depois do p2up (mode-config), com um prazo curto: o up
# espera uma margem depois do p2up em vez de dar timeout com o tunel a subir.
reset_fake; scn reply=$(ev 1),$(ev 8),$(ev 2) action=fd tunnel=up addr=10.0.7.7 utun_delay=3
RSOCK=$MOCK expect "#1: p2up e interface 3 s depois, prazo 1 s -> 0" 0 realx $VPN up -t 1
contains "#1: interface tardia reconhecida" "tunnel: utun9 10.0.7.7"
scn action=close tunnel=down; RSOCK=$MOCK expect "#1: down (interface tardia)" 0 realx $VPN down -q -t 5
# p2up sem interface nova: uma utun ALHEIA ja existente (outra VPN) nunca e tomada pela
# nossa; sai com 5 e a mensagem diz que o fctctld reportou o tunel mas a interface nao veio.
reset_fake; fake ifconfig_extra "$UTUN99"; scn reply=$(ev 1),$(ev 8),$(ev 2) action=close tunnel=none
RSOCK=$MOCK expect "#1: p2up sem interface nova (utun alheia presente) -> 5" 5 realx $VPN up -t 1
contains "#1: timeout explica o p2up sem interface" "fctctld reported the tunnel established (code 2), but no new tunnel interface appeared"
not_contains "#1: a utun alheia nao e a nossa" "tunnel: utun7"
[[ ! -e $TF ]] && ok "#1: sem registo de tunel alheio" || ko "#1: registou a utun alheia"
reset_fake
scn reply=$(ev 1),$(ev 2) action=fd tunnel=none
( trap '' TERM; $H send --socket $MOCK --timeout 1 --listen 5 --hold $T/hf < $T/pkt-d.bin > $T/j )
HP=$(<$T/hf); HP=${HP%% *}; [[ "$(<$T/j)" == *"\"holder_pid\":$HP"* && "$(<$T/hf)" == "$HP $(LC_ALL=C TZ=UTC0 command ps -o lstart= -p $HP | sed 's/ *$//')" && "$(stat -f %Lp $T/hf)" == 600 ]] && ok "o auxiliar regista o processo (pid, inicio UTC, 600)" || ko "registo" "$(<$T/hf) $(<$T/j)"
kill -TERM $HP; sleep 0.5; ! kill -0 $HP 2>/dev/null && ok "SIGTERM termina o processo mesmo herdando TERM ignorado" || { ko "hold ignorou o TERM"; kill -KILL $HP }
j=$($H send --socket $MOCK --timeout 1 --listen 5 --hold $T/nao-existe/hf < $T/pkt-d.bin); sleep 0.3
[[ "$j" != *holder_pid* && "$(holds)" == "$HOLDS0" ]] && ok "sem conseguir registar: o processo e terminado, nunca fica orfao" || ko "orfao sem registo" "$(holds) $j"
# Falha da negociacao ou dry-run nunca deixam um processo.
reset_fake; scn reply=$(ev 1),$(ev 4 "razao") tunnel=none
RSOCK=$MOCK expect "p1down nao deixa processo" 1 realx $VPN up -q -t 5; [[ ! -e $HF ]] && ok "p1down: sem ficheiro de processo" || ko "p1down deixou $HF"
$H hold < /dev/null >/dev/null 2>&1; (( $? == 2 )) && ok "hold recusa um stdin que nao e socket" || ko "hold aceitou /dev/null"
reset_fake

# Auxiliar direto: --listen 0 le so a 1.a (como na 0.9.0); limites; argumentos.
$H send --socket $MOCK --listen 901 < /dev/null >/dev/null 2>&1; (( $? == 2 )) && ok "send: --listen 901 recusado" || ko "listen 901"
$H send --socket $MOCK --listen x < /dev/null >/dev/null 2>&1; (( $? == 2 )) && ok "send: --listen nao numerico recusado" || ko "listen x"
scn reply=$(ev 1),$(ev 4 "razao") tunnel=none
j=$($H send --socket $MOCK --timeout 1 --listen 0 < $T/pkt-d.bin)
[[ "$j" == *'"events":"6:1"'* && "$j" == *'"replies":1'* ]] && ok "send --listen 0: so a 1.a mensagem" || ko "listen 0" "$j"
j=$($H send --socket $MOCK --timeout 1 --listen 5 < $T/pkt-d.bin)
[[ "$j" == *'"events":"6:1,6:4"'* && "$j" == *'"final_event":"p1down"'* && "$j" == *'"final_reason":"razao"'* ]] && ok "send --listen 5: le as duas, final = p1down com razao" || ko "listen 5" "$j"
[[ "$j" != *MARCADOR* ]] && ok "send: o JSON nao tem o corpo cru" || ko "corpo cru no JSON"
# p1up nao fecha o fd: com o servidor a segurar a ligacao, so para no prazo.
scn reply=$(ev 1),$(ev 8) action=hold hold=4 tunnel=none
s0=$SECONDS; j=$($H send --socket $MOCK --timeout 1 --listen 2 < $T/pkt-d.bin)
[[ "$j" == *'"events":"6:1,6:8"'* && "$j" == *'"reply_status":"deadline"'* ]] && ok "send: depois do p1up a ligacao fica aberta ate ao prazo" || ko "p1up fechou cedo" "$j"
sleep 2
many=$(for i in {1..70}; do print -rn -- "$(ev 1),"; done)
scn reply=${many%,} gap=0 tunnel=none
j=$($H send --socket $MOCK --timeout 1 --listen 5 < $T/pkt-d.bin)
[[ "$j" == *'"replies":64'* && "$j" == *'"reply_status":"limit (64 messages)"'* ]] && ok "send: para nas 64 mensagens" || ko "limite" "${j[1,300]}"
scn reply=$(ev 1),0500 tunnel=none
$H send --socket $MOCK --timeout 1 --listen 3 < $T/pkt-d.bin > $T/j 2>/dev/null; rc=$?
(( rc == 1 )) && grep -q 'truncated header' $T/j && ok "send: 2.a mensagem truncada -> 1" || ko "truncada" "$rc $(cat $T/j)"
cfg "$FC"; reset_fake

print "== R1: no modo real o auxiliar e sempre recompilado (cache ignorada)"
REAL_SWIFTC=$(command -v swiftc)
mkdir -p $T/logswift; print -r -- "#!/bin/sh
echo call >> $T/swiftc.log
exec '$REAL_SWIFTC' \"\$@\"" > $T/logswift/swiftc; chmod 755 $T/logswift/swiftc
C3=$T/cache-r1; mkdir -m 700 $C3
cfg "$FC"; : > $T/swiftc.log
PATH=$T/logswift:$PATH VPN_CLI_CACHE=$C3 expect "R1: dry-run compila para a cache" 11 $VPN up -q
PATH=$T/logswift:$PATH VPN_CLI_CACHE=$C3 expect "R1: dry-run reutiliza a cache" 11 $VPN up -q
(( $(wc -l < $T/swiftc.log) == 1 )) && ok "R1: dry-run compilou 1 vez em 2 execucoes" || ko "R1: compilacoes em dry-run: $(wc -l < $T/swiftc.log)"
# Cache "adulterada pelo proprio utilizador": um Mach-O qualquer com manifesto coerente.
# Passa a verificacao (limite conhecido) e o dry-run usa-o; o modo real nao o pode usar.
cp /usr/bin/true $C3/fct-msg-$SUM; chmod 700 $C3/fct-msg-$SUM
shasum -a 256 $C3/fct-msg-$SUM | cut -d' ' -f1 >| $C3/fct-msg-$SUM.sha256
PATH=$T/logswift:$PATH VPN_CLI_CACHE=$C3 expect "R1: dry-run com cache adulterada falha na guarda (1)" 1 $VPN up -q
: > $T/swiftc.log
cfg "$FC"$'\nFORTICLIENT_MODE=real'
scn action=close tunnel=up
PATH=$T/logswift:$PATH VPN_CLI_CACHE=$C3 RSOCK=$MOCK expect "R1: modo real ignora a cache e envia ao mock (0)" 0 realx $VPN up -t 3
python3 -I $here/pktchk.py $T/mock-rx.bin A --user utilizador.teste@example.com >/dev/null && ok "R1: o mock recebeu o CONNECT certo (binario recompilado)" || ko "R1: pacote recebido"
command rm -f $FAKE_DIR/ifconfig_extra
(( $(wc -l < $T/swiftc.log) == 1 )) && ok "R1: modo real recompilou da fonte" || ko "R1: compilacoes em modo real: $(wc -l < $T/swiftc.log)"
PATH=$T/logswift:$PATH VPN_CLI_CACHE=$C3 RSOCK=$MOCK expect "R1: e volta a recompilar no envio seguinte (0)" 0 realx $VPN up -q -t 3
command rm -f $FAKE_DIR/ifconfig_extra
(( $(wc -l < $T/swiftc.log) == 2 )) && ok "R1: uma compilacao por envio" || ko "R1: compilacoes: $(wc -l < $T/swiftc.log)"
cmp -s /usr/bin/true $C3/fct-msg-$SUM && ok "R1: modo real nao tocou na cache" || ko "R1: a cache mudou"
leftover=($C3/.fct-*(DN)); (( ${#leftover} == 0 )) && ok "R1: diretorio privado apagado a saida" || ko "R1: restos" "${(F)leftover}"

print "== R3: temporarios limpos mesmo com SIGTERM durante a compilacao"
mkdir -p $T/slowswift; print -r -- "#!/bin/sh
echo \$\$ > $T/slow.pid
exec sleep 30" > $T/slowswift/swiftc; chmod 755 $T/slowswift/swiftc
C4=$T/cache-r3; mkdir -m 700 $C4; command rm -f $T/slow.pid
cfg "$FC"
PATH=$T/slowswift:$PATH VPN_CLI_CACHE=$C4 $VPN up -q >/dev/null 2>&1 &
VP=$!
for i in {1..100}; do [[ -s $T/slow.pid ]] && break; sleep 0.05; done
during=($C4/.fct-build.*(DN))
(( ${#during} == 1 )) && ok "R3: compila num diretorio privado .fct-build.*" || ko "R3: sem diretorio de compilacao" "$(ls -la $C4)"
kill -TERM $VP; wait $VP; rc=$?
(( rc == 143 )) && ok "R3: SIGTERM -> 143" || ko "R3: rc $rc"
leftover=($C4/.fct-*(DN) $C4/fct-msg-*(DN)); (( ${#leftover} == 0 )) && ok "R3: nada fica na cache" || ko "R3: restos" "${(F)leftover}"
sleep 0.2; ! kill -0 $(cat $T/slow.pid) 2>/dev/null && ok "R3: o swiftc foi terminado" || { ko "R3: o swiftc ficou vivo"; kill $(cat $T/slow.pid) 2>/dev/null }
# Restos antigos (SIGKILL, versao 0.5.0) com mais de 60 min sao apagados; os recentes nao.
mkdir -m 700 $C4/.fct-build.velho $C4/.fct-build.recente; print x > $C4/.fct-msg.ABC123
touch -t $(date -v-2H +%Y%m%d%H%M) $C4/.fct-build.velho $C4/.fct-msg.ABC123
VPN_CLI_CACHE=$C4 expect "R3: arranque normal" 11 $VPN up -q
[[ ! -e $C4/.fct-build.velho && ! -e $C4/.fct-msg.ABC123 ]] && ok "R3: restos antigos apagados" || ko "R3: restos antigos ficaram"
[[ -d $C4/.fct-build.recente ]] && ok "R3: compilacao recente (talvez em curso) preservada" || ko "R3: apagou um diretorio recente"

print "== R2: FORTICLIENT_P12PATH sem links no caminho e so 600/400"
mkdir -p $T/p12dir; print -n p12 > $T/p12dir/c.p12; chmod 600 $T/p12dir/c.p12; ln -s $T/p12dir $T/p12lnk
cfg "$FC"$'\nFORTICLIENT_MODE=real\nFORTICLIENT_P12PATH='"$T"$'/p12lnk/c.p12'
expect "R2: link a meio do caminho -> 3" 3 realx $VPN up; contains "R2: mensagem do link" "goes through a link"
cfg "$FC"$'\nFORTICLIENT_MODE=real\nFORTICLIENT_P12PATH='"$T"$'/p12dir/c.p12'
for m in 700 100 000 640 604 500 200; do
  chmod $m $T/p12dir/c.p12; expect "R2: modo $m -> 3" 3 realx $VPN up
done
contains "R2: mensagem do modo" "it must be 600 or 400"
for m in 600 400; do chmod $m $T/p12dir/c.p12; expect "R2: modo $m passa (sem socket -> 8)" 8 realx $VPN up; done
chmod 600 $T/p12dir/c.p12

print "== R4: status coerente com FORTICLIENT_TUNNEL_NET personalizado"
UTUN5=$'utun7: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\n\tinet 10.5.0.3 --> 10.5.0.3 netmask 0xffffffff'
cfg "$FC"$'\nFORTICLIENT_TUNNEL_NET=10.5.0.0/24'; reset_fake; fake ifconfig_extra "$UTUN5"
expect "R4: tunel na faixa personalizada -> ligado" 0 $VPN status
contains "R4: texto diz que o tunel e deste backend" "FortiClient: tunnel ACTIVE, this backend's (interface utun7 10.5.0.3)"
not_contains "R4: nao diz 'sem tunel'" "sem tunel ativo"
not_contains "R4: sem aviso de two active tunnels" "two active tunnels"
expect "R4: json" 0 $VPN status --json
print -r -- "$OUT" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); assert d["state"]=="Connected" and d["forticlient_active"] is True and "utun7 10.5.0.3" in d["forticlient_detail"], d' \
  && ok "R4: json forticlient_active=true com o tunel do backend" || ko "R4: json incoerente" "$OUT"
reset_fake
expect "R4: sem tunel -> desligado" 4 $VPN status --json
print -r -- "$OUT" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); assert d["state"]=="Disconnected" and d["forticlient_active"] is False, d' \
  && ok "R4: desligado e forticlient_active=false" || ko "R4: json desligado" "$OUT"
cfg "$FC"; fake ifconfig_extra "$UTUN218"
expect "R4: faixa por omissao" 0 $VPN status --json
print -r -- "$OUT" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); assert d["forticlient_detail"].count("utun9 10.0.3.4")==1, d' \
  && ok "R4: interface nao duplicada no detalhe" || ko "R4: detalhe duplicado" "$OUT"
reset_fake

print "== 0.12.0: PSK do Keychain (so no modo real, so contra o mock, keychain de TESTE)"
# Keychain proprio em $T (nunca o login keychain; a lista de procura nao muda).
KC=$T/psk-test.keychain-db; KCS=vpn-cli.test.psk; TPSK='PSK-teste-Q9z!7'
# 0.12.2: PSK de teste com todos os metacaracteres de padrao do zsh.
MPSK='QaPsk[*]?7f3a$Zeta(|)~#<>^\x'
# Nunca dialogos do macOS no ecra de quem corre a suite:
#  - todo o `security` da suite passa por kc(): timeout curto e stdin fechado, para que um
#    pedido interativo falhe em vez de ficar a espera de um clique;
#  - keychain NOVO em $T com password aleatoria desta corrida, desbloqueado e sem auto-lock
#    (set-keychain-settings sem -t nem -l);
#  - itens com -T /usr/bin/security (o unico leitor, sem dialogo de ACL);
#  - nunca toca na lista de procura nem no keychain por omissao;
#  - kc_ready (unlock + find de controlo sob timeout) antes de cada uso: se falhar, a suite
#    PARA (exit 98) em vez de deixar o bin/vpn ler e o macOS abrir um dialogo;
#  - delete-keychain no fim (e no trap EXIT se a suite morrer a meio).
kc() { /usr/bin/timeout ${KC_TMO:-10} /usr/bin/security "$@" </dev/null }
KCPW=$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 32)
kc_ready() {
  local v
  kc unlock-keychain -p "$KCPW" $KC >/dev/null 2>&1 \
    && v=$(KC_TMO=5 kc find-generic-password -s "$1" -a "$2" -w $KC 2>/dev/null) && [[ -n "$v" ]] \
    && { ok "keychain de teste pronto sem dialogo ($1)"; return 0 }
  ko "keychain de teste nao utilizavel sem dialogo ($1); a suite para aqui"
  print "\n$pass ok, $fail falhas (interrompida: keychain de teste)"; exit 98
}
KL0=$(kc list-keychains -d user)
[[ ${#KCPW} == 32 ]] && kc create-keychain -p "$KCPW" $KC && kc unlock-keychain -p "$KCPW" $KC && kc set-keychain-settings $KC \
  && kc add-generic-password -s $KCS -a example-vpn -w "$TPSK" -T /usr/bin/security $KC \
  && kc add-generic-password -s $KCS -a longa -w "$(printf 'p%.0s' {1..81})" -T /usr/bin/security $KC \
  && kc add-generic-password -s $KCS -a meta -w "$MPSK" -T /usr/bin/security $KC \
  && ok "keychain de teste criado em \$T" || ko "keychain de teste"
kc_ready $KCS example-vpn
[[ "$(kc show-keychain-info $KC 2>&1)" == *"no-timeout"* ]] && ok "keychain de teste sem auto-lock" || ko "keychain de teste com auto-lock" "$(kc show-keychain-info $KC 2>&1)"
[[ "$(kc default-keychain -d user)" != *"$KC"* ]] && ok "keychain por omissao intacto" || ko "o keychain por omissao mudou"
[[ "$(kc list-keychains -d user)" == "$KL0" ]] && ok "lista de keychains do utilizador intacta" || ko "a lista de keychains mudou"
print -rn -- "$TPSK" > $T/psk.txt
PK=$'\nFORTICLIENT_MODE=real\nFORTICLIENT_PSK_FROM_KEYCHAIN=yes\nFORTICLIENT_PSK_SERVICE='"$KCS"$'\nFORTICLIENT_PSK_KEYCHAIN='"$KC"
# 1) Leitura certa: a PSK chega ao mock no 0x160; fora do ecra, do log, do argv e do ps.
reset_fake; cfg "$FC$PK"; : > $VPN_CLI_LOG; : > $T/ps-psk.log
scn reply=$(ev 1),$(ev 8) gap=1 action=hold hold=2 tunnel=up
( for i in {1..60}; do ps -axww -o args= >> $T/ps-psk.log 2>/dev/null; sleep 0.1; done ) &
PSP=$!
RSOCK=$MOCK expect "PSK: up real com a PSK do Keychain -> 0" 0 realx $VPN up -t 8
wait $PSP
python3 -I $PKTCHK $T/mock-rx.bin A --user $U --psk-file $T/psk.txt >/dev/null 2>&1 && ok "PSK: o mock recebeu o pacote com a PSK de teste no 0x160 (resto igual)" || ko "PSK no pacote" "$(python3 -I $PKTCHK $T/mock-rx.bin A --user $U --psk-file $T/psk.txt 2>&1)"
not_contains "PSK: fora do ecra" "$TPSK"
! grep -qF -- "$TPSK" $VPN_CLI_LOG && ok "PSK: fora do log" || ko "PSK no log"
grep -q 'real: PSK read from the Keychain' $VPN_CLI_LOG && ok "PSK: o log diz que foi lida (sem o valor)" || ko "log da PSK"
(( $(wc -l < $T/ps-psk.log) > 100 )) && ! grep -qF -- "$TPSK" $T/ps-psk.log && ok "PSK: ausente do argv de todos os processos (ps amostrado durante o up)" || ko "PSK no ps ou amostra vazia"
command rm -f $T/ps-psk.log $FAKE_DIR/ifconfig_extra $FAKE_DIR/route_iface
# Gravador de argv/stdin (como no D2): a PSK so segue por stdin.
X3=$T/root/bin/vpn-psk-rec
python3 -I - $VPN $X3 $T <<'PY3'
import sys
src, dst, t = sys.argv[1:4]
s = open(src).read()
old = 'fct_exec() { "$FCT_HELPER_BIN" "$@" }'
assert s.count(old) == 1
new = ('fct_exec() { print -r -- "ARGV: $*" >> %s/argv-psk.log; '
       'if [[ $1 == build ]]; then tee -a %s/stdin-psk.log | "$FCT_HELPER_BIN" "$@"; else "$FCT_HELPER_BIN" "$@"; fi }') % (t, t)
open(dst, "w").write(s.replace(old, new))
PY3
chmod +x $X3; : > $T/argv-psk.log; : > $T/stdin-psk.log; scn action=close tunnel=up
RSOCK=$MOCK expect "PSK: copia gravadora envia ao mock (0)" 0 realx $X3 up -q -t 3
! grep -qF -- "$TPSK" $T/argv-psk.log && grep -q '^ARGV: send' $T/argv-psk.log && ok "PSK: argv do auxiliar (build e send) sem a PSK" || ko "PSK em argv" "$(cat $T/argv-psk.log)"
tr '\0' '\n' < $T/stdin-psk.log | grep -qxF -- "preshared_key=$TPSK" && ok "PSK: segue por stdin (NUL) ao build" || ko "PSK nao veio por stdin"
command rm -f $T/stdin-psk.log $FAKE_DIR/ifconfig_extra $FAKE_DIR/route_iface
# 1b) 0.12.1 (resalva do qa): o servidor ECOA a PSK na razao -> 0 ocorrencias no ecra e no log.
TPSKL=${(L)TPSK}
for c in 4 6; do
  reset_fake; cfg "$FC$PK"; : > $VPN_CLI_LOG
  scn reply=$(ev 1),$(ev $c "falha IKE_AUTH: psk '$TPSK' recusada ($TPSKL) para $U") tunnel=none
  OUT=$(realx env RSOCK=$MOCK VPN_CLI_FCT_SOCKET=$MOCK $VPN up -t 5 2>&1); rc=$?
  (( rc == 1 )) && ok "PSK ecoada (codigo $c): up -> 1" || ko "PSK ecoada codigo $c: rc $rc" "$OUT"
  [[ "${(L)OUT}" != *"${(L)TPSK}"* ]] && ok "PSK ecoada (codigo $c): 0 ocorrencias no ecra (maiusculas ou nao)" || ko "PSK no ecra (codigo $c)" "$OUT"
  ! grep -qiF -- "$TPSK" $VPN_CLI_LOG && ok "PSK ecoada (codigo $c): 0 ocorrencias no log" || ko "PSK no log (codigo $c)"
  [[ "$OUT" == *"falha IKE_AUTH: psk '<REDACTED>' recusada (<REDACTED>) para <REDACTED>"* ]] && ok "PSK ecoada (codigo $c): razao mostrada com PSK e user redigidos" || ko "razao redigida (codigo $c)" "$OUT"
  grep -q "reason: falha IKE_AUTH: psk '<REDACTED>' recusada (<REDACTED>)" $VPN_CLI_LOG && ok "PSK ecoada (codigo $c): razao redigida no log" || ko "log da razao (codigo $c)" "$(tail -3 $VPN_CLI_LOG)"
done
# Texto livre noutro msgtype (caminho 0.9.0) com a PSK -> tambem redigido.
reset_fake; cfg "$FC$PK"; : > $VPN_CLI_LOG
scn reply=$(rep 1 txt "Invalid psk $TPSK") tunnel=none
OUT=$(realx env VPN_CLI_FCT_SOCKET=$MOCK $VPN up -t 3 2>&1)
[[ "${(L)OUT}" != *"${(L)TPSK}"* && "$OUT" == *"Invalid psk <REDACTED>"* ]] && ok "PSK em texto de erro (msgtype 1): redigida no ecra" || ko "PSK texto msgtype 1" "$OUT"
! grep -qiF -- "$TPSK" $VPN_CLI_LOG && ok "PSK em texto de erro: fora do log" || ko "PSK no log (texto)"
# 0.12.2 (achado do qa): PSK com metacaracteres de padrao -> continua redigida.
print -rn -- "$MPSK" > $T/mpsk.txt
for c in 4 6 txt; do
  reset_fake; cfg "$FC$PK"$'\nFORTICLIENT_PSK_ACCOUNT=meta'; : > $VPN_CLI_LOG
  if [[ $c == txt ]]; then scn reply=$(rep 1 txt "Invalid psk $MPSK / ${(L)MPSK}") tunnel=none
  else scn reply=$(ev 1),$(ev $c "psk $MPSK recusada (${(U)MPSK})") tunnel=none; fi
  OUT=$(realx env VPN_CLI_FCT_SOCKET=$MOCK $VPN up -t 5 2>&1)
  [[ "${(L)OUT}" != *"${(L)MPSK}"* && "$OUT" == *"<REDACTED>"* ]] && ok "PSK com metacaracteres ($c): 0 ocorrencias no ecra" || ko "PSK com metacaracteres no ecra ($c)" "$OUT"
  ! grep -qiF -- "$MPSK" $VPN_CLI_LOG && ok "PSK com metacaracteres ($c): 0 ocorrencias no log" || ko "PSK com metacaracteres no log ($c)"
done
python3 -I $PKTCHK $T/mock-rx.bin A --user $U --psk-file $T/mpsk.txt >/dev/null 2>&1 && ok "PSK com metacaracteres: chega intacta ao 0x160" || ko "PSK meta no pacote" "$(python3 -I $PKTCHK $T/mock-rx.bin A --user $U --psk-file $T/mpsk.txt 2>&1)"
# Sem a PSK na razao: nada muda (a redacao nao estraga o texto).
reset_fake; cfg "$FC$PK"; : > $VPN_CLI_LOG
scn reply=$(ev 1),$(ev 4 "Ipsec Phase 1 is down: no proposal chosen" -104) tunnel=none
OUT=$(realx env VPN_CLI_FCT_SOCKET=$MOCK $VPN up -t 5 2>&1)
[[ "$OUT" == *"Phase 1 down (p1down, code 4, detail -104): Ipsec Phase 1 is down: no proposal chosen"* && "$OUT" != *"<REDACTED>"* ]] && ok "sem PSK na razao: texto intacto, sem marcadores" || ko "razao sem PSK alterada" "$OUT"
grep -q 'real: p1down reason: Ipsec Phase 1 is down: no proposal chosen$' $VPN_CLI_LOG && ok "sem PSK na razao: log intacto" || ko "log sem PSK" "$(tail -3 $VPN_CLI_LOG)"
# Fora do modo real (sem PSK lida) a redacao nao atua.
grep -q '^typeset -ga FCT_SECRETS=()$' $VPN && ok "FCT_SECRETS comeca vazia" || ko "FCT_SECRETS"
# 2) Item inexistente: 3, mensagem clara, NADA enviado.
reset_fake; cfg "$FC$PK"$'\nFORTICLIENT_PSK_ACCOUNT=nao-existe'; n0=$(mock_n)
RSOCK=$MOCK expect "PSK: item inexistente -> 3" 3 realx $VPN up -t 3
contains "PSK: mensagem do item em falta" "PSK not found in the Keychain (service \"$KCS\", account \"nao-existe\""
contains "PSK: diz como gravar" "security add-generic-password -s $KCS -a nao-existe -w"
[[ "$(mock_n)" == "$n0" ]] && ok "PSK: item em falta nao enviou nada" || ko "PSK: enviou sem PSK"
# Conta = utilizador (sensivel): redigida na mensagem (D4).
cfg "$FC$PK"$'\nFORTICLIENT_PSK_ACCOUNT='"$U"
RSOCK=$MOCK expect "PSK: conta igual ao user, em falta -> 3" 3 realx $VPN up -t 3
not_contains "PSK: user redigido na mensagem" "$U"; contains "PSK: marcador" "account \"<REDACTED>\""
# 3) Keychain inexistente; PSK longa demais: 3, nada enviado.
cfg "$FC"$'\nFORTICLIENT_MODE=real\nFORTICLIENT_PSK_FROM_KEYCHAIN=yes\nFORTICLIENT_PSK_KEYCHAIN='"$T"$'/nao-existe.keychain-db'
RSOCK=$MOCK expect "PSK: keychain inexistente -> 3" 3 realx $VPN up -t 3; contains "PSK: keychain em falta" "the keychain FORTICLIENT_PSK_KEYCHAIN does not exist"
cfg "$FC$PK"$'\nFORTICLIENT_PSK_ACCOUNT=longa'
RSOCK=$MOCK expect "PSK: 81 bytes -> 3" 3 realx $VPN up -t 3; contains "PSK: longa demais" "has 81 bytes; the CONNECT accepts at most 80"
not_contains "PSK longa fora do ecra" "pppppppppp"
[[ "$(mock_n)" == "$n0" ]] && ok "PSK: nenhum destes casos enviou" || ko "PSK: envio indevido"
# 4) Erro de leitura (acesso negado/cancelado): copia com um `security` falso que sai com 51 -> 9.
mkdir -p $T/fakesec; print -r -- $'#!/bin/sh\nexit 51' > $T/fakesec/security; chmod 755 $T/fakesec/security
X4=$T/root/bin/vpn-psk-deny
python3 -I -c 'import sys; s=open(sys.argv[1]).read(); o="readonly FCT_SECURITY_BIN=/usr/bin/security"; assert s.count(o)==1; open(sys.argv[2],"w").write(s.replace(o,"readonly FCT_SECURITY_BIN="+sys.argv[3]))' $VPN $X4 $T/fakesec/security; chmod +x $X4
cfg "$FC$PK"
RSOCK=$MOCK expect "PSK: leitura negada -> 9" 9 realx $X4 up -t 3; contains "PSK: mensagem de acesso" "could not read the PSK from the Keychain"; contains "PSK: codigo" "security code 51"
print -r -- $'#!/bin/sh\nexit 0' > $T/fakesec/security
RSOCK=$MOCK expect "PSK: valor vazio -> 3" 3 realx $X4 up -t 3; contains "PSK: vazia" "the PSK in the Keychain is empty"
print -r -- $'#!/bin/sh\nprintf "a\\tb"' > $T/fakesec/security
RSOCK=$MOCK expect "PSK: caracter de controlo -> 3" 3 realx $X4 up -t 3; contains "PSK: controlo" "control characters"
[[ "$(mock_n)" == "$n0" ]] && ok "PSK: erros de leitura nao enviaram" || ko "PSK: envio apos erro"
# 5) O down nao le a PSK (o DISCONNECT nao a leva): com item em falta continua a enviar.
cfg "$FC$PK"$'\nFORTICLIENT_PSK_ACCOUNT=nao-existe'; fake ifconfig_extra "$UTUN218"; scn action=close tunnel=down
RSOCK=$MOCK expect "PSK: down nao le o Keychain -> 0" 0 realx $VPN down -q -t 3
python3 -I $PKTCHK $T/mock-rx.bin disconnect >/dev/null 2>&1 && ok "PSK: DISCONNECT de 148 B sem PSK" || ko "PSK: disconnect"
reset_fake
# 6) Dry-run: o Keychain nunca e lido (keychain inexistente nao faz falhar) e a PSK fica vazia.
cfg "$FC"$'\nFORTICLIENT_PSK_FROM_KEYCHAIN=yes\nFORTICLIENT_PSK_SERVICE='"$KCS"$'\nFORTICLIENT_PSK_KEYCHAIN='"$T"$'/nao-existe.keychain-db'
FCT_MANGLE="tee $T/pkt-psk-dry.bin" expect "PSK: dry-run nao le o Keychain -> 11" 11 $XS up
contains "PSK: dry-run explica" "psk:        from the Keychain in real mode (service $KCS"
python3 -I $PKTCHK $T/pkt-psk-dry.bin A >/dev/null 2>&1 && ok "PSK: dry-run com preshared_key vazio" || ko "PSK: dry-run pacote"
cfg "$FC"; expect "PSK: dry-run sem PSK" 11 $VPN up; contains "PSK: diz que nao ha" "psk:        none (FORTICLIENT_PSK_FROM_KEYCHAIN=no)"
# Omissao (sem a chave): PSK ligada, item vpn-cli-forticlient-psk/<vpnname>; o dry-run nao o le.
cfg $'BACKEND=forticlient\nFORTICLIENT_VPNNAME=example-vpn\nFORTICLIENT_SERVER=vpn.example.com\nFORTICLIENT_XAUTH=no'
expect "PSK: omissao em dry-run -> 11" 11 $VPN up; contains "PSK: omissao = Keychain, servico e conta" "psk:        from the Keychain in real mode (service vpn-cli-forticlient-psk, account example-vpn)"
( cfg_guard $'FORTICLIENT_MODE=real' ) >/dev/null; (( $? == 99 )) && ok "guarda dos testes: modo real com a PSK por omissao e recusado" || ko "guarda dos testes"
( cfg_guard $'FORTICLIENT_MODE=real\nFORTICLIENT_PSK_FROM_KEYCHAIN=no\nFORTICLIENT_PASS_FROM_KEYCHAIN=no' ) >/dev/null; (( $? == 0 )) && ok "guarda dos testes: PSK e password desligadas passam" || ko "guarda dos testes (no)"
( cfg_guard $'FORTICLIENT_MODE=real\nFORTICLIENT_PSK_FROM_KEYCHAIN=no' ) >/dev/null; (( $? == 99 )) && ok "guarda dos testes: password por omissao (login keychain) recusada" || ko "guarda dos testes (password)"
# 7) Real sem PSK: aviso.
reset_fake; cfg "$FC"$'\nFORTICLIENT_MODE=real'; scn action=close tunnel=up
RSOCK=$MOCK expect "PSK: real sem PSK envia (0) com aviso" 0 realx $VPN up -t 3; contains "PSK: aviso" "no PSK in the CONNECT"
reset_fake
# 8) Config e parse.
cfg "$FC"$'\nFORTICLIENT_PSK_FROM_KEYCHAIN=talvez'; expect "PSK: valor invalido -> 3" 3 $VPN status
cfg "$FC"$'\nFORTICLIENT_PSK=abc'; expect "PSK: a PSK no config continua recusada -> 3" 3 $VPN status; contains "PSK: aspeto de segredo" "key that looks like a secret"
cfg "$FC"$'\nFORTICLIENT_PSK_VALUE=abc'; expect "PSK: outra chave PSK_* continua recusada -> 3" 3 $VPN status
cfg "$FC"$'\nFORTICLIENT_PSK_SERVICE=a b'; expect "PSK: servico invalido -> 3" 3 $VPN status
cfg "$FC"$'\nFORTICLIENT_PSK_KEYCHAIN=rel/kc'; expect "PSK: keychain relativo -> 3" 3 $VPN status
cfg "$FC"$'\nFORTICLIENT_PSK_KEYCHAIN=/a/../kc'; expect "PSK: keychain com .. -> 3" 3 $VPN status
cfg "$FC"
OUT=$(print -rN -- "preshared_key=$TPSK" vpnname=x server=y | $H build --msgtype 1 | $H parse)
contains "parse redige a PSK" '"preshared_key":"<REDACTED>"'; not_contains "parse sem a PSK" "$TPSK"
print "== 0.13.0: password do utilizador do Keychain (EAP-MSCHAPv2), so contra o mock, keychain de TESTE"
KCP=vpn-cli.test.password; TPASS='Pw[*]?(x|y)~#<>^$Senha!9\z'
kc unlock-keychain -p "$KCPW" $KC \
  && kc add-generic-password -s $KCP -a example-vpn -w "$TPASS" -T /usr/bin/security $KC \
  && kc add-generic-password -s $KCP -a longa -w "$(printf 'q%.0s' {1..129})" -T /usr/bin/security $KC \
  && kc add-generic-password -s $KCP -a limite -w "$(printf 'r%.0s' {1..128})" -T /usr/bin/security $KC \
  && ok "itens de password de teste criados no keychain de teste" || ko "itens de password"
kc_ready $KCP example-vpn
print -rn -- "$TPASS" > $T/pass.txt
PW=$'\nFORTICLIENT_PASS_FROM_KEYCHAIN=yes\nFORTICLIENT_PASS_SERVICE='"$KCP"$'\nFORTICLIENT_PASS_KEYCHAIN='"$KC"
# 1) PSK + password no mesmo up: os dois no pacote (0x160 e 0xd5), fora do ecra/log/argv/ps.
reset_fake; cfg "$FC$PK$PW"; : > $VPN_CLI_LOG; : > $T/ps-pw.log; n0=$(mock_n)
scn reply=$(ev 1),$(ev 8) gap=1 action=hold hold=2 tunnel=up
( for i in {1..60}; do ps -axww -o args= >> $T/ps-pw.log 2>/dev/null; sleep 0.1; done ) &
PSP=$!
OUT=$(realx env VPN_CLI_FCT_SOCKET=$MOCK $VPN up -t 8 2>&1); rc=$?
wait $PSP
(( rc == 0 )) && ok "password: up real com PSK + password do Keychain -> 0" || ko "password: up rc $rc" "$OUT"
python3 -I $PKTCHK $T/mock-rx.bin A --user $U --psk-file $T/psk.txt --password-file $T/pass.txt >/dev/null 2>&1 \
  && ok "password: o mock recebeu password (0xd5) e PSK (0x160) de teste, user real, resto igual" || ko "password no pacote" "$(python3 -I $PKTCHK $T/mock-rx.bin A --user $U --psk-file $T/psk.txt --password-file $T/pass.txt 2>&1)"
[[ "${(L)OUT}" != *"${(L)TPASS}"* && "${(L)OUT}" != *"${(L)TPSK}"* ]] && ok "password: fora do ecra (e a PSK tambem)" || ko "segredo no ecra" "$OUT"
! grep -qiF -- "$TPASS" $VPN_CLI_LOG && ! grep -qiF -- "$TPSK" $VPN_CLI_LOG && ok "password: fora do log (e a PSK tambem)" || ko "segredo no log"
grep -q 'real: user password read from the Keychain' $VPN_CLI_LOG && grep -q 'real: PSK read from the Keychain' $VPN_CLI_LOG && ok "password: o log diz que os dois foram lidos (sem valores)" || ko "log das leituras"
(( $(wc -l < $T/ps-pw.log) > 100 )) && ! grep -qF -- "$TPASS" $T/ps-pw.log && ok "password: ausente do argv de todos os processos (ps amostrado)" || ko "password no ps ou amostra vazia"
[[ "$(mock_n)" == $(( n0 + 1 )) ]] && ok "password: um so envio" || ko "envios: $(( $(mock_n) - n0 ))"
command rm -f $T/ps-pw.log $FAKE_DIR/ifconfig_extra $FAKE_DIR/route_iface
# Gravador: a password segue por stdin (sem o marcador "x", sem chave repetida) e nunca no argv.
: > $T/argv-psk.log; : > $T/stdin-psk.log; scn action=close tunnel=up
OUT=$(realx env VPN_CLI_FCT_SOCKET=$MOCK $X3 up -q -t 3 2>&1)
! grep -qF -- "$TPASS" $T/argv-psk.log && ok "password: argv do auxiliar sem a password" || ko "password em argv"
tr '\0' '\n' < $T/stdin-psk.log | grep -qxF -- "password=$TPASS" && ok "password: segue por stdin (NUL)" || ko "password nao veio por stdin"
! tr '\0' '\n' < $T/stdin-psk.log | grep -qx 'password=x' && ok "password: o marcador x saiu" || ko "marcador ainda enviado"
command rm -f $T/stdin-psk.log $FAKE_DIR/ifconfig_extra $FAKE_DIR/route_iface
# 2) Eco do servidor (razoes 4/6 e texto noutro msgtype), password com metacaracteres -> 0 ocorrencias.
for c in 4 6 txt; do
  reset_fake; cfg "$FC$PK$PW"; : > $VPN_CLI_LOG
  if [[ $c == txt ]]; then scn reply=$(rep 1 txt "EAP 691 for pw $TPASS / ${(U)TPASS}") tunnel=none
  else scn reply=$(ev 1),$(ev $c "EAP-MSCHAPv2 691: pw $TPASS (${(L)TPASS}) psk $TPSK") tunnel=none; fi
  OUT=$(realx env VPN_CLI_FCT_SOCKET=$MOCK $VPN up -t 5 2>&1)
  [[ "${(L)OUT}" != *"${(L)TPASS}"* && "${(L)OUT}" != *"${(L)TPSK}"* && "$OUT" == *"<REDACTED>"* ]] && ok "password ecoada ($c): 0 ocorrencias no ecra" || ko "password ecoada no ecra ($c)" "$OUT"
  ! grep -qiF -- "$TPASS" $VPN_CLI_LOG && ! grep -qiF -- "$TPSK" $VPN_CLI_LOG && ok "password ecoada ($c): 0 ocorrencias no log" || ko "password ecoada no log ($c)"
done
# 3) Erros: nada enviado.
reset_fake; n0=$(mock_n)
cfg "$FC$PK$PW"$'\nFORTICLIENT_PASS_ACCOUNT=nao-existe'
OUT=$(realx env VPN_CLI_FCT_SOCKET=$MOCK $VPN up -t 3 2>&1); rc=$?
(( rc == 3 )) && [[ "$OUT" == *"user password not found in the Keychain (service \"$KCP\", account \"nao-existe\""* && "$OUT" == *"security add-generic-password -s $KCP -a nao-existe -w"* ]] \
  && ok "password: item inexistente -> 3 com o comando para gravar" || ko "password item em falta (rc $rc)" "$OUT"
cfg "$FC$PK$PW"$'\nFORTICLIENT_PASS_ACCOUNT=longa'
OUT=$(realx env VPN_CLI_FCT_SOCKET=$MOCK $VPN up -t 3 2>&1); rc=$?
(( rc == 3 )) && [[ "$OUT" == *"the user password in the Keychain has 129 bytes; the CONNECT accepts at most 128"* && "$OUT" != *qqqqqqqq* ]] && ok "password: 129 bytes -> 3 (char[129])" || ko "password longa (rc $rc)" "$OUT"
cfg "$FC"$'\nFORTICLIENT_MODE=real\nFORTICLIENT_PASS_FROM_KEYCHAIN=yes\nFORTICLIENT_PASS_KEYCHAIN='"$T"$'/nao-existe.keychain-db'
OUT=$(realx env VPN_CLI_FCT_SOCKET=$MOCK $VPN up -t 3 2>&1); rc=$?
(( rc == 3 )) && [[ "$OUT" == *"the keychain FORTICLIENT_PASS_KEYCHAIN does not exist"* ]] && ok "password: keychain inexistente -> 3" || ko "password keychain (rc $rc)" "$OUT"
# A PSK valida mas a password em falta: nada enviado (os dois leem-se antes de montar).
[[ "$(mock_n)" == "$n0" ]] && ok "password: nenhum erro enviou nada" || ko "password: envio indevido"
X5=$T/root/bin/vpn-pw-deny
python3 -I -c 'import sys; s=open(sys.argv[1]).read(); o="readonly FCT_SECURITY_BIN=/usr/bin/security"; assert s.count(o)==1; open(sys.argv[2],"w").write(s.replace(o,"readonly FCT_SECURITY_BIN="+sys.argv[3]))' $VPN $X5 $T/fakesec/security; chmod +x $X5
cfg "$FC"$'\nFORTICLIENT_MODE=real\nFORTICLIENT_PASS_FROM_KEYCHAIN=yes\nFORTICLIENT_PASS_KEYCHAIN='"$KC"
print -r -- $'#!/bin/sh\nexit 51' > $T/fakesec/security
OUT=$(realx env VPN_CLI_FCT_SOCKET=$MOCK $X5 up -t 3 2>&1); rc=$?
(( rc == 9 )) && [[ "$OUT" == *"could not read the user password from the Keychain"* ]] && ok "password: acesso negado -> 9" || ko "password negada (rc $rc)" "$OUT"
print -r -- $'#!/bin/sh\nexit 0' > $T/fakesec/security
OUT=$(realx env VPN_CLI_FCT_SOCKET=$MOCK $X5 up -t 3 2>&1); rc=$?
(( rc == 3 )) && [[ "$OUT" == *"the user password in the Keychain is empty"* ]] && ok "password: vazia -> 3" || ko "password vazia (rc $rc)" "$OUT"
print -r -- $'#!/bin/sh\nprintf "a\\nb"' > $T/fakesec/security
OUT=$(realx env VPN_CLI_FCT_SOCKET=$MOCK $X5 up -t 3 2>&1); rc=$?
(( rc == 3 )) && [[ "$OUT" == *"control characters"* ]] && ok "password: caracter de controlo -> 3" || ko "password controlo (rc $rc)" "$OUT"
[[ "$(mock_n)" == "$n0" ]] && ok "password: erros de leitura nao enviaram" || ko "password: envio apos erro"
# 4) Limite: 128 bytes passa e chega inteiro ao 0xd5.
reset_fake; cfg "$FC$PK$PW"$'\nFORTICLIENT_PASS_ACCOUNT=limite'; scn action=close tunnel=up
printf 'r%.0s' {1..128} > $T/pass128.txt
OUT=$(realx env VPN_CLI_FCT_SOCKET=$MOCK $VPN up -q -t 3 2>&1); rc=$?
(( rc == 0 )) && python3 -I $PKTCHK $T/mock-rx.bin A --user $U --psk-file $T/psk.txt --password-file $T/pass128.txt >/dev/null 2>&1 \
  && ok "password: 128 bytes (limite) aceite e inteira no 0xd5 com NUL" || ko "password 128 (rc $rc)" "$OUT"
command rm -f $FAKE_DIR/ifconfig_extra $FAKE_DIR/route_iface
# 5) Opcao B: sem credenciais, o Keychain da password nao e lido (conta inexistente nao falha).
reset_fake; cfg "$FC$PK$PW"$'\nFORTICLIENT_XAUTH=no\nFORTICLIENT_PASS_ACCOUNT=nao-existe'; scn action=close tunnel=up
OUT=$(realx env VPN_CLI_FCT_SOCKET=$MOCK $VPN up -q -t 3 2>&1); rc=$?
(( rc == 0 )) && python3 -I $PKTCHK $T/mock-rx.bin B --psk-file $T/psk.txt >/dev/null 2>&1 && ok "password: opcao B nao le a password (sem user nem password no pacote)" || ko "password opcao B (rc $rc)" "$OUT"
command rm -f $FAKE_DIR/ifconfig_extra $FAKE_DIR/route_iface
# 6) PASS=no com opcao A: marcador e aviso 691.
reset_fake; cfg "$FC$PK"; scn action=close tunnel=up
OUT=$(realx env VPN_CLI_FCT_SOCKET=$MOCK $VPN up -t 3 2>&1)
[[ "$OUT" == *"user password = placeholder"* ]] && python3 -I $PKTCHK $T/mock-rx.bin A --user $U --psk-file $T/psk.txt >/dev/null 2>&1 && ok "password: desligada -> marcador x e aviso 691" || ko "password desligada" "$OUT"
command rm -f $FAKE_DIR/ifconfig_extra $FAKE_DIR/route_iface
# 7) Dry-run: o Keychain da password nao e lido; a omissao e mostrada; config.
cfg $'BACKEND=forticlient\nFORTICLIENT_VPNNAME=example-vpn\nFORTICLIENT_SERVER=vpn.example.com\nFORTICLIENT_USER=utilizador.teste@example.com\nFORTICLIENT_PASS_KEYCHAIN='"$T"$'/nao-existe.keychain-db'
expect "password: dry-run nao le o Keychain -> 11" 11 $VPN up
contains "password: omissao = Keychain, servico e conta" "password:   from the Keychain in real mode (service vpn-cli-forticlient-password, account example-vpn"
cfg "$FC"$'\nFORTICLIENT_PASS_FROM_KEYCHAIN=talvez'; expect "password: valor invalido -> 3" 3 $VPN status
cfg "$FC"$'\nFORTICLIENT_PASS_SERVICE=a b'; expect "password: servico invalido -> 3" 3 $VPN status
cfg "$FC"$'\nFORTICLIENT_PASS_KEYCHAIN=rel/kc'; expect "password: keychain relativo -> 3" 3 $VPN status
cfg "$FC"$'\nFORTICLIENT_PASSWORD=abc'; expect "password: a password no config continua recusada -> 3" 3 $VPN status
cfg "$FC"$'\nFORTICLIENT_PASS_VALUE=abc'; expect "password: outra chave PASS_* continua recusada -> 3" 3 $VPN status
cfg "$FC"

print "== 0.14.0/0.14.2: SSO/SAML pelo browser (so contra mocks HTTP(S) e o mock do fctctld; keychain de TESTE para a PSK)"
# Mock do gateway (127.0.0.1; http, e https com uma CA de teste): POST /saml_login? ->
# 200 com window.location para /saml?<sessao>; GET /saml -> 302 para o listener
# (porta do REDIRECT_PORT do POST) com ?id=; GET /remote/saml/auth_id?id= -> HTML com
# tokenid e username. O modo vem de $T/saml-mode em cada pedido; os pedidos ficam em
# $T/saml-req.log e o corpo do POST em $T/saml-post.log.
read SP SPS SR <<< "$(python3 -I -c 'import socket
s=[socket.socket() for _ in range(3)]
[x.bind(("127.0.0.1",0)) for x in s]
print(*[x.getsockname()[1] for x in s]); [x.close() for x in s]')"
TTOK='TOK[*]?(x|y)~#<>^$Tid!9\zQ'; TSID='ID+abc/9=Zq'; TSU=Sso.Utilizador@Example.org
print -rn -- "$TTOK" > $T/tok.txt
# CA de teste (30 dias) e certificado do mock para IP:127.0.0.1.
( cd $T && openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 30 -subj "/CN=vpn-cli teste CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  && openssl req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=127.0.0.1" \
  && printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n' > leaf.ext \
  && openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out leaf.pem -days 30 -extfile leaf.ext ) >/dev/null 2>&1 \
  && ok "SSO: CA e certificado de teste gerados" || ko "SSO: certificados de teste"
cat > $T/samlmock.py <<'PYM'
import sys, http.server, urllib.parse, time, ssl
port, t, scheme = int(sys.argv[1]), sys.argv[2], sys.argv[3]
SID = open(t + "/saml-id").read()
USR = open(t + "/saml-user").read()
def tok(): return open(t + "/tok.txt").read()
class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, code, body=b"", hdr=()):
        self.send_response(code)
        for k, v in hdr: self.send_header(k, v)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def mode(self):
        return open(t + "/saml-mode").read().strip()
    def do_POST(self):
        mode = self.mode()
        u = urllib.parse.urlparse(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        open(t + "/saml-req.log", "a").write("POST " + self.path + "\n")
        open(t + "/saml-post.log", "w").write(body + "\n" + self.headers.get("Content-Type", "") + "\n" + self.headers.get("User-Agent", "") + "\n")
        if u.path != "/saml_login": return self.send(404)
        # Como o gateway real (chief, 0.14.1): sem o campo UID fecha sem resposta.
        if "UID" not in urllib.parse.parse_qs(body, keep_blank_values=True): self.close_connection = True; return
        rp = urllib.parse.parse_qs(body).get("REDIRECT_PORT", ["0"])[0]
        open(t + "/saml-rport", "w").write(rp)
        if mode == "start500": return self.send(500, b"erro")
        if mode == "startbad": return self.send(200, b"<html><body>sem location</body></html>")
        loc = "%s://127.0.0.1:%d/saml?53abdef128473e22" % (scheme, port)
        if mode == "startevil": loc = "%s://127.0.0.2:%d/saml?x" % (scheme, port)
        if mode == "startpath": loc = "%s://127.0.0.1:%d/outro?x" % (scheme, port)
        return self.send(200, ('<html><body><script language="JavaScript">window.location="%s";</script></body></html>' % loc).encode())
    def do_GET(self):
        mode = self.mode()
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query)
        open(t + "/saml-req.log", "a").write("GET " + u.path + ("?id-ok" if q.get("id") == [SID] else "") + "\n")
        if u.path == "/saml":
            # Formato do redirect ($T/saml-redir): direct = o do gateway real (0.14.2),
            # ?tokenid=&username= percent-encoded; id = ?id= (troca no auth_id).
            rp = open(t + "/saml-rport").read().strip(); fmt = open(t + "/saml-redir").read().strip()
            qt = lambda v: urllib.parse.quote(v, safe="")
            qs = {"direct": "tokenid=%s&username=%s" % (qt(tok()), qt(USR)),
                  "direct-nouser": "tokenid=%s" % qt(tok()),
                  "direct-long": "tokenid=%s&username=%s" % ("T" * 129, qt(USR)),
                  "direct-ctrl": "tokenid=a%%20b&username=%s" % qt(USR),
                  "direct-baduser": "tokenid=%s&username=%s" % (qt(tok()), "u" * 65),
                  "empty": "error=1"}.get(fmt, "id=" + qt(SID))
            return self.send(302, hdr=[("Location", "http://127.0.0.1:%s/?%s" % (rp, qs))])
        if u.path == "/remote/saml/auth_id":
            if q.get("id") != [SID]: return self.send(403)
            if mode == "http500": return self.send(500, b"erro")
            if mode == "slow": time.sleep(4)
            if mode == "drop": self.close_connection = True; return
            if mode == "redirect": return self.send(302, hdr=[("Location", "%s://127.0.0.2:%d/x" % (scheme, port))])
            tk0 = {"notoken": "", "long": "t" * 129, "ctrl": "a b"}.get(mode, tok())
            user = "" if mode == "nouser" else ('<input type="hidden" name="username" value="%s">' % USR)
            tk = "" if mode == "notoken" else ('<input type="hidden" name="tokenid" value="%s">' % tk0)
            return self.send(200, ("<html><body><form>%s%s</form></body></html>" % (user, tk)).encode())
        self.send(404)
s = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
if scheme == "https":
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(t + "/leaf.pem", t + "/leaf.key")
    s.socket = c.wrap_socket(s.socket, server_side=True)
s.serve_forever()
PYM
print -rn -- "$TSID" > $T/saml-id; print -rn -- "$TSU" > $T/saml-user; print ok > $T/saml-mode; print direct > $T/saml-redir; : > $T/saml-req.log; print 0 > $T/saml-rport
python3 -I $T/samlmock.py $SP $T http & SAMLPID=$!
python3 -I $T/samlmock.py $SPS $T https & SAMLSPID=$!
# "Browser" falso: segue o URL do login (pedido ao favicon do listener primeiro, como
# um browser real), in the background, com o atraso de $T/browser-delay; modos none
# (nada) e fail. Confia so na CA de teste.
print -r -- '#!/bin/sh
T='"$T"'
printf "%s\n" "$*" >> $T/browser-args.log
case "$1" in -a) [ -e $T/front-fail ] && exit 1; exit 0 ;; -g) shift ;; esac
printf "%s\n" "$1" >> $T/browser.log
case "$(cat $T/browser-mode)" in none) exit 0 ;; fail) exit 1 ;; esac
( sleep "$(cat $T/browser-delay)"; /usr/bin/curl -s -o /dev/null --max-time 5 "http://127.0.0.1:$(cat $T/saml-rport)/favicon.ico"; /usr/bin/curl -sL --cacert $T/ca.pem -o $T/last-page.html --max-time 20 "$1" ) </dev/null >/dev/null 2>&1 &
exit 0' > $T/fakebrowser; chmod 755 $T/fakebrowser
print follow > $T/browser-mode; print 0.3 > $T/browser-delay; : > $T/browser.log
for i in {1..50}; do /usr/bin/curl -s -o /dev/null "http://127.0.0.1:$SP/x" && break; sleep 0.1; done
for i in {1..50}; do /usr/bin/curl -s --cacert $T/ca.pem -o /dev/null "https://127.0.0.1:$SPS/x" && break; sleep 0.1; done
SSOENV=(env VPN_CLI_FCT_SOCKET=$MOCK VPN_CLI_SAML_BASE=http://127.0.0.1:$SP VPN_CLI_SAML_OPEN=$T/fakebrowser)
SSOENVS=(env VPN_CLI_FCT_SOCKET=$MOCK VPN_CLI_SAML_BASE=https://127.0.0.1:$SPS VPN_CLI_SAML_OPEN=$T/fakebrowser)
SS=$'\nFORTICLIENT_AUTH=saml\nFORTICLIENT_SAML_TIMEOUT=10\nFORTICLIENT_SAML_HTTP_TIMEOUT=2'
# Opcao A com SSO: a password do Keychain nao e lida (conta inexistente nao falha).
SSPW=$'\nFORTICLIENT_PASS_FROM_KEYCHAIN=yes\nFORTICLIENT_PASS_SERVICE='"$KCP"$'\nFORTICLIENT_PASS_KEYCHAIN='"$KC"$'\nFORTICLIENT_PASS_ACCOUNT=nao-existe'
sso_mode() { print -r -- "$1" > $T/saml-mode }
sso_redir() { print -r -- "$1" > $T/saml-redir }
# 0.14.4: o UID que o gateway (mock) recebeu no POST; o user (0x94) tem de ser este.
# 0.14.5: por omissao e o UUID do ioreg FALSO, sem tracos e em maiusculas (nunca o real).
HWU=0000AAAA11112222BBBB44444444CCCC
suid() { local l; l=$(head -1 $T/saml-post.log); print -r -- "${l##*&UID=}" }
# 1) Fluxo completo (porta dinamica por omissao): POST saml_login -> /saml -> redirect ->
#    auth_id -> tokenid no 0xd5, UID do POST no 0x94.
reset_fake; cfg "$FC$PK$SSPW$SS"; : > $VPN_CLI_LOG; : > $T/ps-sso.log; : > $T/saml-req.log; : > $T/browser.log; sso_mode ok; n0=$(mock_n)
scn reply=$(ev 1),$(ev 8) gap=1 action=hold hold=2 tunnel=up
( for i in {1..60}; do ps -axww -o args= >> $T/ps-sso.log 2>/dev/null; sleep 0.1; done ) &
PSP=$!
OUT=$(realx $SSOENV $VPN up -t 8 2>&1); rc=$?
wait $PSP
(( rc == 0 )) && ok "SSO: up real com tokenid do SSO -> 0" || ko "SSO: up rc $rc" "$OUT"
python3 -I $PKTCHK $T/mock-rx.bin A --user "$(suid)" --psk-file $T/psk.txt --password-file $T/tok.txt >/dev/null 2>&1 \
  && ok "SSO: tokenid do redirect (percent-decoded) no password (0xd5), user (0x94) = UID do POST saml_login, PSK e resto iguais" \
  || ko "SSO no pacote" "$(python3 -I $PKTCHK $T/mock-rx.bin A --user "$(suid)" --psk-file $T/psk.txt --password-file $T/tok.txt 2>&1)"
grep -qF 'history.replaceState(null,"","/")' $T/last-page.html && ! grep -qF -- "$TTOK" $T/last-page.html && ok "0.14.7: a pagina final limpa o endereco e nao repete o tokenid" || ko "pagina final" "$(cat $T/last-page.html)"
! grep -qaiF -- "$TSU" $T/mock-rx.bin && ! grep -qai 'sso.utilizador' $T/mock-rx.bin && ok "SSO: o username devolvido pelo SSO NAO vai no pacote (so informativo)" || ko "SSO: username do SSO no pacote"
grep -q 'real: SSO: EAP user = fctUID.*source: hardware UUID; value never logged' $VPN_CLI_LOG && ok "SSO: o log diz a origem do user do EAP" || ko "SSO: log do user" "$(cat $VPN_CLI_LOG)"
[[ "$(<$T/saml-req.log)" == $'POST /saml_login?\nGET /saml' ]] && ok "SSO: redirect ?tokenid=&username= (formato real) usado direto: POST /saml_login?, /saml no browser, SEM auth_id" || ko "SSO: pedidos ao gateway" "$(cat $T/saml-req.log)"
[[ "$(cat $T/browser.log)" == "http://127.0.0.1:$SP/saml?53abdef128473e22" ]] && ok "SSO: o browser abre o window.location do saml_login" || ko "SSO: URL do browser" "$(cat $T/browser.log)"
rp=$(<$T/saml-rport); pl=("${(@f)$(<$T/saml-post.log)}")
[[ "${pl[1]}" =~ "^REDIRECT_PORT=$rp&UID=$HWU$" && $rp == <1024-65535> && "${pl[2]}" == application/x-www-form-urlencoded && "${pl[3]}" == Mozilla/5.0* ]] \
  && ok "SSO: POST urlencoded com REDIRECT_PORT=$rp (porta livre) e UID = UUID de hardware (sem tracos, maiusculas), UA de browser" || ko "SSO: corpo do POST" "$(cat $T/saml-post.log)"
[[ "${(L)OUT}" != *"${(L)TTOK}"* && "${(L)OUT}" != *"${(L)TSU}"* && "${(L)OUT}" != *sso.utilizador* && "$OUT" != *"$TSID"* ]] && ok "SSO: tokenid, id e username fora do ecra" || ko "SSO: segredo no ecra" "$OUT"
[[ "$OUT" == *"SSO: requesting the login at http://127.0.0.1:$SP and opening the browser"* && "$OUT" == *"redirect at 127.0.0.1 (free port)"* ]] && ok "SSO: o ecra diz o que vai acontecer" || ko "SSO: mensagem do browser" "$OUT"
! grep -qiF -- "$TTOK" $VPN_CLI_LOG && ! grep -qiF -- "$TSU" $VPN_CLI_LOG && ! grep -qF -- "$TSID" $VPN_CLI_LOG && ok "SSO: tokenid, id e username fora do log" || ko "SSO: segredo no log"
grep -q 'real: SSO completed in .*tokenid received (never logged); username returned by the SSO' $VPN_CLI_LOG && ok "SSO: o log regista o SSO sem valores" || ko "SSO: log" "$(cat $VPN_CLI_LOG)"
(( $(wc -l < $T/ps-sso.log) > 100 )) && ! grep -qF -- "$TTOK" $T/ps-sso.log && ! grep -qF -- "$TSID" $T/ps-sso.log && ! grep -qF -- "${TSID//+/%2B}" $T/ps-sso.log \
  && ok "SSO: tokenid e id ausentes do argv de todos os processos (ps amostrado)" || ko "SSO: segredo no ps ou amostra vazia ($(wc -l < $T/ps-sso.log) linhas)" "$(grep -F -e "$TTOK" -e "${TSID//+/%2B}" -e "$TSID" $T/ps-sso.log | sort -u | cut -c1-300)"
UID1=$(suid)
[[ "$UID1" == "$HWU" && "${(L)OUT}" != *"${(L)UID1}"* ]] && ! grep -qiF -- "$UID1" $VPN_CLI_LOG && ! grep -qiF -- "$UID1" $T/ps-sso.log && ok "SSO: UID fora do ecra, do log e do argv (ps)" || ko "SSO: UID exposto"
grep -q 'fct-msg saml --port' $T/ps-sso.log && ok "SSO: o auxiliar saml foi apanhado no ps (a amostra cobre a espera)" || ko "SSO: auxiliar saml nao visto no ps"
[[ "$(mock_n)" == $(( n0 + 1 )) ]] && ok "SSO: um so envio" || ko "SSO: envios $(( $(mock_n) - n0 ))"
command rm -f $T/ps-sso.log $FAKE_DIR/ifconfig_extra $FAKE_DIR/route_iface
# Gravador: tokenid e user seguem por stdin ao build; argv do auxiliar (saml, build, send) sem eles.
: > $T/argv-psk.log; : > $T/stdin-psk.log; scn action=close tunnel=up
OUT=$(realx $SSOENV $X3 up -q -t 3 2>&1); rc=$?
(( rc == 0 )) && grep -q '^ARGV: saml --port' $T/argv-psk.log && ! grep -qF -- "$TTOK" $T/argv-psk.log && ! grep -qF -- "$TSU" $T/argv-psk.log \
  && ! grep -qF -- "$(suid)" $T/argv-psk.log && [[ "$(suid)" == "$UID1" ]] && ok "SSO: argv do auxiliar sem tokenid, username nem UID; UID igual entre tentativas" || ko "SSO: argv (rc $rc)" "$(cat $T/argv-psk.log)"
tr '\0' '\n' < $T/stdin-psk.log | grep -qxF -- "password=$TTOK" && tr '\0' '\n' < $T/stdin-psk.log | grep -qxF -- "user=$(suid)" \
  && (( $(tr '\0' '\n' < $T/stdin-psk.log | grep -c '^password=') == 1 && $(tr '\0' '\n' < $T/stdin-psk.log | grep -c '^user=') == 1 )) \
  && ok "SSO: tokenid e user por stdin (NUL), sem marcador nem chave repetida" || ko "SSO: stdin" "$(tr '\0' '\n' < $T/stdin-psk.log | grep -v preshared)"
command rm -f $T/stdin-psk.log $FAKE_DIR/ifconfig_extra $FAKE_DIR/route_iface
# 0.14.2: alternativa ?id= -> auth_id continua a funcionar.
reset_fake; cfg "$FC$PK$SS"; : > $VPN_CLI_LOG; : > $T/saml-req.log; sso_mode ok; sso_redir id; scn action=close tunnel=up
OUT=$(realx $SSOENV $VPN up -q -t 3 2>&1); rc=$?
(( rc == 0 )) && python3 -I $PKTCHK $T/mock-rx.bin A --user "$(suid)" --psk-file $T/psk.txt --password-file $T/tok.txt >/dev/null 2>&1 \
  && [[ "$(<$T/saml-req.log)" == $'POST /saml_login?\nGET /saml\nGET /remote/saml/auth_id?id-ok' ]] \
  && ok "SSO: alternativa ?id= -> auth_id (id + / = codificados) -> tokenid no 0xd5" || ko "SSO: alternativa ?id= (rc $rc)" "$OUT$(cat $T/saml-req.log)"
! grep -qF -- "$TSID" $VPN_CLI_LOG && [[ "$OUT" != *"$TSID"* ]] && ok "SSO: id fora do ecra e do log" || ko "SSO: id exposto"
sso_redir direct; command rm -f $FAKE_DIR/ifconfig_extra $FAKE_DIR/route_iface
# Token realista (32 hex maiusculas, como o do gateway real).
print -rn -- 9F3C0A7B12E44D58A6B0C1D2E3F40516 > $T/tok.txt
reset_fake; cfg "$FC$PK$SS"; : > $VPN_CLI_LOG; scn action=close tunnel=up
OUT=$(realx $SSOENV $VPN up -q -t 3 2>&1); rc=$?
(( rc == 0 )) && python3 -I $PKTCHK $T/mock-rx.bin A --user "$(suid)" --psk-file $T/psk.txt --password-file $T/tok.txt >/dev/null 2>&1 \
  && ! grep -qi 9F3C0A7B12E44D58A6B0C1D2E3F40516 $VPN_CLI_LOG && ok "SSO: tokenid hex de 32 no 0xd5, fora do log" || ko "SSO: tokenid hex (rc $rc)" "$OUT"
print -rn -- "$TTOK" > $T/tok.txt; command rm -f $FAKE_DIR/ifconfig_extra $FAKE_DIR/route_iface
# Porta fixa e UID configurados: vao no POST; o redirect chega a essa porta.
reset_fake; cfg "$FC$PK$SS"$'\nFORTICLIENT_SAML_REDIRECT_PORT='"$SR"$'\nFORTICLIENT_FCTUID=fct-UID_42.501-abcdef'; sso_mode ok; scn action=close tunnel=up
OUT=$(realx $SSOENV $VPN up -q -t 3 2>&1); rc=$?
(( rc == 0 )) && [[ "$(head -1 $T/saml-post.log)" == "REDIRECT_PORT=$SR&UID=fct-UID_42.501-abcdef" ]] \
  && python3 -I $PKTCHK $T/mock-rx.bin A --user fct-UID_42.501-abcdef --psk-file $T/psk.txt --password-file $T/tok.txt >/dev/null 2>&1 && ok "SSO: porta fixa e FORTICLIENT_FCTUID no POST e no user (0x94)" || ko "SSO: porta fixa/UID (rc $rc)" "$OUT$(cat $T/saml-post.log)"
command rm -f $FAKE_DIR/ifconfig_extra $FAKE_DIR/route_iface
# 2) HTTPS: sem ancora extra, um certificado que o sistema nao conhece -> 8 (TLS nunca
#    desligado); com FORTICLIENT_SAML_CA_FILE (a CA de teste) -> fluxo completo.
reset_fake; cfg "$FC$PK$SS"; sso_mode ok; : > $T/browser.log; n0=$(mock_n)
OUT=$(realx $SSOENVS $VPN up -t 3 2>&1); rc=$?
(( rc == 8 )) && [[ "$OUT" == *"SSO: the gateway did not respond to saml_login (gateway TLS certificate did not validate"* && "$OUT" == *FORTICLIENT_SAML_CA_FILE* && ! -s $T/browser.log ]] \
  && ok "SSO: TLS nao validado -> 8, browser nao aberto, sugere FORTICLIENT_SAML_CA_FILE" || ko "SSO: TLS sem ancora (rc $rc)" "$OUT"
[[ "$(mock_n)" == "$n0" ]] && ok "SSO: TLS falhado nao enviou nada" || ko "SSO: envio apos TLS falhado"
reset_fake; cfg "$FC$PK$SS"$'\nFORTICLIENT_SAML_CA_FILE='"$T"/ca.pem; sso_mode ok; scn action=close tunnel=up
OUT=$(realx $SSOENVS $VPN up -q -t 3 2>&1); rc=$?
(( rc == 0 )) && python3 -I $PKTCHK $T/mock-rx.bin A --user "$(suid)" --psk-file $T/psk.txt --password-file $T/tok.txt >/dev/null 2>&1 \
  && ok "SSO: HTTPS com FORTICLIENT_SAML_CA_FILE -> tokenid no 0xd5" || ko "SSO: HTTPS com ancora (rc $rc)" "$OUT"
command rm -f $FAKE_DIR/ifconfig_extra $FAKE_DIR/route_iface
cfg "$FC$PK$SS"$'\nFORTICLIENT_SAML_CA_FILE='"$T"/nao-existe.pem
OUT=$(realx $SSOENVS $VPN up -t 3 2>&1); rc=$?
(( rc == 3 )) && [[ "$OUT" == *"FORTICLIENT_SAML_CA_FILE does not exist"* ]] && ok "SSO: CA_FILE inexistente -> 3" || ko "SSO: CA_FILE inexistente (rc $rc)" "$OUT"
# 3) Eco do tokenid/username pelo servidor (razao 4 e texto) -> 0 ocorrencias.
for c in 4 txt; do
  reset_fake; cfg "$FC$PK$SS"; : > $VPN_CLI_LOG; sso_mode ok
  if [[ $c == txt ]]; then scn reply=$(rep 1 txt "EAP 691 token ${(U)TTOK} user $TSU") tunnel=none
  else scn reply=$(ev 1),$(ev 4 "EAP-MSCHAPv2 691: tokenid $TTOK (${(L)TTOK}) user ${(U)TSU}") tunnel=none; fi
  OUT=$(realx $SSOENV $VPN up -t 5 2>&1)
  [[ "${(L)OUT}" != *"${(L)TTOK}"* && "${(L)OUT}" != *sso.utilizador* && "$OUT" == *"<REDACTED>"* ]] && ok "SSO: tokenid/username ecoados ($c) -> 0 no ecra" || ko "SSO: eco no ecra ($c)" "$OUT"
  ! grep -qiF -- "$TTOK" $VPN_CLI_LOG && ! grep -qi 'sso.utilizador' $VPN_CLI_LOG && ok "SSO: tokenid/username ecoados ($c) -> 0 no log" || ko "SSO: eco no log ($c)"
done
# 4) 0.14.4 (sec. 31): o user do EAP e o UID do POST, nunca o username do SSO nem o
#    FORTICLIENT_USER, e nunca vazio.
reset_fake; cfg "$FC$PK$SS"; sso_mode ok; sso_redir direct-nouser; scn action=close tunnel=up
OUT=$(realx $SSOENV $VPN up -q -t 3 2>&1); rc=$?
(( rc == 0 )) && python3 -I $PKTCHK $T/mock-rx.bin A --user "$(suid)" --psk-file $T/psk.txt --password-file $T/tok.txt >/dev/null 2>&1 \
  && ! grep -qaF -- "$U" $T/mock-rx.bin && ok "SSO: sem username devolvido -> user = UID, o FORTICLIENT_USER nao vai no 0x94" || ko "SSO: sem username (rc $rc)" "$OUT"
command rm -f $FAKE_DIR/ifconfig_extra $FAKE_DIR/route_iface
FCNU=${FC/$'\nFORTICLIENT_USER=utilizador.teste@example.com'/}
reset_fake; cfg "$FCNU$PK$SS"; sso_mode ok; sso_redir direct; scn action=close tunnel=up
OUT=$(realx $SSOENV $VPN up -q -t 3 2>&1); rc=$?
(( rc == 0 )) && python3 -I $PKTCHK $T/mock-rx.bin A --user "$(suid)" --psk-file $T/psk.txt --password-file $T/tok.txt >/dev/null 2>&1 \
  && ok "SSO: sem FORTICLIENT_USER -> 0, user = UID, tokenid no 0xd5" || ko "SSO: sem FORTICLIENT_USER (rc $rc)" "$OUT"
command rm -f $FAKE_DIR/ifconfig_extra $FAKE_DIR/route_iface
# O mesmo pelo auth_id (HTML sem username): user = UID.
reset_fake; cfg "$FC$PK$SS"; sso_mode nouser; sso_redir id; scn action=close tunnel=up
OUT=$(realx $SSOENV $VPN up -q -t 3 2>&1); rc=$?
(( rc == 0 )) && python3 -I $PKTCHK $T/mock-rx.bin A --user "$(suid)" --psk-file $T/psk.txt --password-file $T/tok.txt >/dev/null 2>&1 \
  && ok "SSO: auth_id sem username -> user = UID no 0x94" || ko "SSO: auth_id sem username (rc $rc)" "$OUT"
sso_mode ok; sso_redir direct; command rm -f $FAKE_DIR/ifconfig_extra $FAKE_DIR/route_iface
# FORTICLIENT_FCTUID definido: vai no POST e no 0x94, redigido no ecra e no log.
TFU=FctUid-Teste.0042
for rd in direct id; do
  reset_fake; cfg "$FC$PK$SS"$'\nFORTICLIENT_FCTUID='"$TFU"; : > $VPN_CLI_LOG; sso_redir $rd
  if [[ $rd == direct ]]; then scn reply=$(ev 1),$(ev 4 "EAP 691 user $TFU (${(L)TFU}) token $TTOK") tunnel=none
  else scn action=close tunnel=up; fi
  OUT=$(realx $SSOENV $VPN up -t 3 2>&1); rc=$?
  python3 -I $PKTCHK $T/mock-rx.bin A --user "$TFU" --psk-file $T/psk.txt --password-file $T/tok.txt >/dev/null 2>&1 \
    && ! grep -qaiF -- "$TSU" $T/mock-rx.bin && ok "SSO ($rd): FORTICLIENT_FCTUID no 0x94, tokenid no 0xd5, username do SSO fora do pacote" \
    || ko "SSO ($rd): FORTICLIENT_FCTUID no pacote (rc $rc)" "$OUT$(python3 -I $PKTCHK $T/mock-rx.bin A --user "$TFU" --psk-file $T/psk.txt --password-file $T/tok.txt 2>&1)"
  [[ "${(L)OUT}" != *"${(L)TFU}"* && "${(L)OUT}" != *"${(L)TTOK}"* ]] && ! grep -qiF -- "$TFU" $VPN_CLI_LOG && ! grep -qiF -- "$TTOK" $VPN_CLI_LOG \
    && ok "SSO ($rd): FORTICLIENT_FCTUID e tokenid fora do ecra e do log" || ko "SSO ($rd): fuga do FORTICLIENT_FCTUID" "$OUT"
  grep -q 'real: SSO: EAP user = fctUID.*source: FORTICLIENT_FCTUID; value never logged' $VPN_CLI_LOG && ok "SSO ($rd): o log diz a origem do user sem o valor" || ko "SSO ($rd): log com FORTICLIENT_FCTUID" "$(cat $VPN_CLI_LOG)"
  command rm -f $FAKE_DIR/ifconfig_extra $FAKE_DIR/route_iface
done
sso_redir direct
cfg "$FC$SS"$'\nFORTICLIENT_FCTUID='"$TFU"; OUT=$($VPN config 2>&1)
[[ "$OUT" == *"FORTICLIENT_FCTUID=<REDACTED>"* && "${(L)OUT}" != *"${(L)TFU}"* ]] && ok "SSO: config mostra FORTICLIENT_FCTUID=<REDACTED>" || ko "SSO: config sem redacao" "$OUT"
OUT=$($VPN up 2>&1); rc=$?
(( rc == 11 )) && [[ "$OUT" == *"sso user:   EAP user = fctUID, the same as saml_login's (source: FORTICLIENT_FCTUID; here the placeholder); the SSO username"* && "$OUT" != *"$TFU"* && "${(L)OUT}" != *"${(L)TTOK}"* ]] && ok "SSO: dry-run diz que o user vem do FORTICLIENT_FCTUID, redigido, sem tokenid" || ko "SSO: dry-run com FORTICLIENT_FCTUID (rc $rc)" "$OUT"
cfg "$FC$PK$SS"$'\nFORTICLIENT_FCTUID=a"b'; OUT=$($VPN status 2>&1); rc=$?
(( rc == 3 )) && [[ "$OUT" == *"invalid FORTICLIENT_FCTUID"* && "$OUT" != *'a"b'* ]] && ok "SSO: invalid FORTICLIENT_FCTUID -> 3 sem eco" || ko "SSO: FCTUID invalido (rc $rc)" "$OUT"
cfg "$FC$PK$SS"$'\nFORTICLIENT_FCTUID='"$(printf 'f%.0s' {1..64})"; expect "SSO: FORTICLIENT_FCTUID com 64 caracteres -> 3" 3 $VPN status
cfg "$FC$PK$SS"$'\nFORTICLIENT_FCTUID='"$(printf 'f%.0s' {1..63})"; expect "SSO: FORTICLIENT_FCTUID com 63 caracteres aceite" 4 $VPN status -q
cfg "$FC"$'\nFORTICLIENT_FCTUID=x'; expect "SSO: FORTICLIENT_FCTUID curto -> 3" 3 $VPN status
# 0.14.5: FORTICLIENT_SAML_UID obsoleta: qualquer valor e ignorado, sem erro nem eco.
for v in x 'a"b' Obsoleto-Valor-0123456789; do
  reset_fake; cfg "$FC$PK$SS"$'\nFORTICLIENT_SAML_UID='"$v"; scn action=close tunnel=up
  OUT=$(realx $SSOENV $VPN up -t 3 2>&1); rc=$?
  (( rc == 0 )) && [[ "$(suid)" == "$HWU" && "$OUT" == *"obsolete keys ignored in the config: FORTICLIENT_SAML_UID"* ]] && { [[ $v == x ]] || [[ "$OUT" != *"$v"* ]] } \
    && python3 -I $PKTCHK $T/mock-rx.bin A --user $HWU --psk-file $T/psk.txt --password-file $T/tok.txt >/dev/null 2>&1 \
    && ok "SSO: FORTICLIENT_SAML_UID obsoleta (${#v} car.) ignorada com aviso -> 0, fctUID no 0x94" || ko "SSO: SAML_UID obsoleta (rc $rc)" "$OUT"
  command rm -f $FAKE_DIR/ifconfig_extra $FAKE_DIR/route_iface
done
OUT=$($VPN status -q 2>&1); rc=$?; (( rc == 4 )) && [[ -z "$OUT" ]] && ok "SSO: chave obsoleta nao incomoda o status" || ko "SSO: status com chave obsoleta (rc $rc)" "$OUT"
# Precedencia do fctUID: ems_id.conf > custome_machine_id.conf > UUID de hardware.
CMI=$T/fct-home/conf/custome_machine_id.conf; mkdir -p ${CMI:h}
fuid() { # nome origem esperado
  reset_fake; cfg "$FC$PK$SS"; : > $VPN_CLI_LOG; scn action=close tunnel=up
  OUT=$(realx $SSOENV $VPN up -t 3 2>&1); rc=$?
  (( rc == 0 )) && [[ "$(suid)" == "$3" ]] && python3 -I $PKTCHK $T/mock-rx.bin A --user "$3" --psk-file $T/psk.txt --password-file $T/tok.txt >/dev/null 2>&1 \
    && grep -qF "(source: $2; value never logged)" $VPN_CLI_LOG && ! grep -qiF -- "$3" $VPN_CLI_LOG && [[ "${(L)OUT}" != *"${(L)3}"* ]] \
    && ok "fctUID: $1" || ko "fctUID: $1 (rc $rc, POST $(suid))" "$OUT"
  command rm -f $FAKE_DIR/ifconfig_extra $FAKE_DIR/route_iface
}
print -r -- '{bbbbbbbb-0000-1111-2222-333333333333}' > $CMI
fuid "custome_machine_id.conf (sem tracos nem chavetas, caixa intacta) no POST e no 0x94" custome_machine_id.conf bbbbbbbb000011112222333333333333
print -rn -- $'AAAAAAAA-0000-1111-2222-333333333333\r\nsegunda linha' > $T/ems_id.conf
fuid "ems_id.conf ganha ao custome_machine_id.conf; so a 1.a linha, sem CR" ems_id.conf AAAAAAAA000011112222333333333333
chmod 000 $T/ems_id.conf
fuid "ems_id.conf ilegivel -> custome_machine_id.conf (como a GUI)" custome_machine_id.conf bbbbbbbb000011112222333333333333
chmod 600 $T/ems_id.conf
# Como a GUI: 8 bytes ou menos no ficheiro escolhido -> UUID (nao o outro ficheiro).
for v in '' 'Curto-9'; do
  print -r -- "$v" > $T/ems_id.conf
  fuid "ems_id.conf com $(( ${#v} + 1 )) bytes -> UUID de hardware" "hardware UUID" $HWU
done
print -r -- 'Curto-99' > $T/ems_id.conf; fuid "ems_id.conf com 9 bytes -> usado" ems_id.conf Curto99
for v in 'tem espacos no meio 0123456789' "$(printf 'z%.0s' {1..64})"; do
  print -r -- "$v" > $T/ems_id.conf; reset_fake; cfg "$FC$PK$SS"; : > $T/saml-req.log; n0=$(mock_n)
  OUT=$(realx $SSOENV $VPN up -t 3 2>&1); rc=$?
  (( rc == 3 )) && [[ "$OUT" == *"the machine id in $T/ems_id.conf is invalid"* && ! -s $T/saml-req.log && "$(mock_n)" == "$n0" ]] && { [[ -z "$v" ]] || [[ "$OUT" != *"$v"* ]] } \
    && ok "fctUID: ems_id.conf invalido (${#v} car.) -> 3 sem eco, sem login nem envio" || ko "fctUID: ems_id.conf invalido (rc $rc)" "$OUT"
done
command rm -f $T/ems_id.conf $CMI
reset_fake; print -r -- '"IOPlatformUUID" = "curto"' > $FAKE_DIR/ioreg; cfg "$FC$PK$SS"; : > $T/saml-req.log; n0=$(mock_n)
OUT=$(realx $SSOENV $VPN up -t 3 2>&1); rc=$?
(( rc == 1 )) && [[ "$OUT" == *"could not read the Mac hardware UUID"* && ! -s $T/saml-req.log && "$(mock_n)" == "$n0" ]] && ok "fctUID: ioreg sem UUID -> 1, sem login nem envio" || ko "fctUID: ioreg sem UUID (rc $rc)" "$OUT"
reset_fake
# Dry-run: o user (0x94) do pacote nunca vai vazio.
cfg "$FC"$'\nFORTICLIENT_AUTH=saml'; OUT=$($VPN up 2>&1); rc=$?
(( rc == 11 )) && [[ "$OUT" == *'"user":"<REDACTED>"'* ]] && ok "SSO: dry-run com user (0x94) nao vazio (marcador)" || ko "SSO: dry-run com user vazio (rc $rc)" "$OUT"
for i in '' 'a b' "$(printf 'u%.0s' {1..65})"; do
  print -rn -- "$i" | $H saml --port 0 --timeout 1 --base http://127.0.0.1:1 >/dev/null 2>&1; (( $? == 2 )) && ok "fct-msg saml: UID invalido no stdin (${#i} car.) -> 2" || ko "fct-msg saml: UID invalido aceite (${#i} car.)"
done
# 0.14.2: redirect direto invalido ou sem tokenid nem id -> 8, nada enviado.
n0=$(mock_n)
for m in direct-long:"the redirect tokenid has 129 bytes" direct-ctrl:"the redirect tokenid has 3 bytes or invalid characters" direct-baduser:"the redirect username is invalid" empty:"the gateway redirect brought no tokenid or id"; do
  cfg "$FC$PK$SS"; sso_redir ${m%%:*}
  OUT=$(realx $SSOENV $VPN up -t 3 2>&1); rc=$?
  (( rc == 8 )) && [[ "$OUT" == *"SSO: ${m#*:}"* && "$OUT" == *"nothing sent"* ]] && ok "SSO: redirect ${m%%:*} -> 8" || ko "SSO: redirect ${m%%:*} (rc $rc)" "$OUT"
done
[[ "$(mock_n)" == "$n0" ]] && ok "SSO: redirects invalidos nao enviaram nada" || ko "SSO: envio apos redirect invalido"
sso_redir direct
# 5) Erros do saml_login (o browser nao chega a abrir) e do auth_id -> 8, nada enviado.
for m in start500:"the gateway responded HTTP 500 to saml_login" startbad:"the saml_login response has no window.location" startevil:"the saml_login response has no window.location" startpath:"the saml_login response has no window.location"; do
  cfg "$FC$PK$SS"; sso_mode ${m%%:*}; : > $T/browser.log
  OUT=$(realx $SSOENV $VPN up -t 3 2>&1); rc=$?
  (( rc == 8 )) && [[ "$OUT" == *"SSO: ${m#*:}"* && "$OUT" == *"nothing sent"* && ! -s $T/browser.log ]] && ok "SSO: ${m%%:*} -> 8, browser nao aberto" || ko "SSO: ${m%%:*} (rc $rc)" "$OUT"
done
sso_redir id
for m in notoken:"the auth_id response has no tokenid" http500:"the gateway responded HTTP 500 to auth_id" long:"the tokenid has 129 bytes" ctrl:"the tokenid has 3 bytes or invalid characters" slow:"the gateway did not respond to auth_id" drop:"the gateway did not respond to auth_id" redirect:"the gateway responded HTTP 302 to auth_id"; do
  cfg "$FC$PK$SS"; sso_mode ${m%%:*}
  OUT=$(realx $SSOENV $VPN up -t 3 2>&1); rc=$?
  (( rc == 8 )) && [[ "$OUT" == *"SSO: ${m#*:}"* && "$OUT" == *"nothing sent"* && "$OUT" != *"$TSID"* ]] && ok "SSO: ${m%%:*} -> 8 com mensagem clara" || ko "SSO: ${m%%:*} (rc $rc)" "$OUT"
done
sso_mode ok; sso_redir direct
OUT=$(realx env VPN_CLI_FCT_SOCKET=$MOCK VPN_CLI_SAML_BASE=http://127.0.0.1:1 VPN_CLI_SAML_OPEN=$T/fakebrowser $VPN up -t 3 2>&1); rc=$?
(( rc == 8 )) && [[ "$OUT" == *"SSO: the gateway did not respond to saml_login"* ]] && ok "SSO: gateway em baixo -> 8" || ko "SSO: gateway em baixo (rc $rc)" "$OUT"
# 6) Browser: sem redirect no tempo -> 5; o browser nao abre -> 8; porta fixa ocupada -> 7.
print none > $T/browser-mode; cfg "$FC$PK$SS"; s0=$SECONDS
OUT=$(realx $SSOENV $VPN up -t 3 2>&1); rc=$?
(( rc == 5 )) && [[ "$OUT" == *"SSO: no browser redirect to 127.0.0.1:"*" in time"* ]] && (( SECONDS - s0 >= 9 && SECONDS - s0 <= 16 )) \
  && ok "SSO: sem login no browser em FORTICLIENT_SAML_TIMEOUT -> 5 ($(( SECONDS - s0 ))s)" || ko "SSO: timeout do browser (rc $rc, $(( SECONDS - s0 ))s)" "$OUT"
print fail > $T/browser-mode
OUT=$(realx $SSOENV $VPN up -t 3 2>&1); rc=$?
(( rc == 8 )) && [[ "$OUT" == *"SSO: could not open the browser"* ]] && ok "SSO: browser nao abre -> 8" || ko "SSO: browser falha (rc $rc)" "$OUT"
print follow > $T/browser-mode; : > $T/browser.log; : > $T/saml-req.log
python3 -I -c 'import socket,sys,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1",int(sys.argv[1]))); s.listen(1); time.sleep(15)' $SR & BUSY=$!
sleep 0.5
cfg "$FC$PK$SS"$'\nFORTICLIENT_SAML_REDIRECT_PORT='"$SR"
OUT=$(realx $SSOENV $VPN up -t 3 2>&1); rc=$?
kill $BUSY 2>/dev/null; wait $BUSY 2>/dev/null
(( rc == 7 )) && [[ "$OUT" == *"SSO: port 127.0.0.1:$SR is already in use"* && ! -s $T/browser.log && ! -s $T/saml-req.log ]] && ok "SSO: porta de redirect fixa ocupada -> 7 (sem POST nem browser)" || ko "SSO: porta ocupada (rc $rc)" "$OUT"
[[ "$(mock_n)" == "$n0" ]] && ok "SSO: nenhum erro enviou nada ao fctctld" || ko "SSO: envio indevido apos erro"
# 7) O tempo do login no browser nao conta no CONNECT_TIMEOUT do up.
reset_fake; cfg "$FC$PK$SS"; sso_mode ok; print 4 > $T/browser-delay
scn reply=$(ev 1),$(ev 8) gap=1 action=hold hold=2 tunnel=up
OUT=$(realx $SSOENV $VPN up -t 3 2>&1); rc=$?
(( rc == 0 )) && ok "SSO: login de 4s com up -t 3 -> 0 (a espera do browser nao gasta o timeout)" || ko "SSO: timeout com login lento (rc $rc)" "$OUT"
command rm -f $FAKE_DIR/ifconfig_extra $FAKE_DIR/route_iface
# 7b) 0.15.0: browser discreto. Sessao viva: so `open -g`, nada vem para a frente.
bg() { : > $T/browser-args.log; : > $T/browser.log; : > $VPN_CLI_LOG; reset_fake; scn reply=$(ev 1),$(ev 2) action=fd tunnel=up; OUT=$(realx $SSOENV $VPN up $1 -t 5 2>&1); rc=$?
  scn action=close tunnel=down; realx $SSOENV $VPN down -q >/dev/null 2>&1; BA=("${(@f)$(<$T/browser-args.log)}"); }
LOGIN="http://127.0.0.1:$SP/saml?53abdef128473e22"
print 0.3 > $T/browser-delay; cfg "$FC$PK$SS"; bg
(( rc == 0 && $#BA == 1 )) && [[ "$BA[1]" == "-g $LOGIN" && "$OUT" == *"in the background"* && "$OUT" != *"a login is required"* ]] && ok "discreto: login silencioso, so 'open -g'" || ko "discreto (rc $rc)" "$BA / $OUT"
grep -q 'SSO completed.*browser: background' $VPN_CLI_LOG && ok "discreto: o log diz segundo plano" || ko "log discreto" "$(grep SSO $VPN_CLI_LOG)"
print 7 > $T/browser-delay; bg -q
(( rc == 0 && $#BA == 2 )) && [[ "$BA[1]" == "-g $LOGIN" && "$BA[2]" == "-a /"*.app && "$OUT" == *"SSO: a login is required"* ]] && ok "discreto: sem resposta em 5 s, browser para a frente uma vez, sem 2.o separador, com aviso mesmo com -q" || ko "discreto: frente (rc $rc)" "$BA / $OUT"
grep -q 'SSO completed.*browser: brought to the front' $VPN_CLI_LOG && ok "discreto: o log diz que veio para a frente" || ko "log frente" "$(grep SSO $VPN_CLI_LOG)"
[[ "$OUT$(<$VPN_CLI_LOG)" != *"$TTOK"* && "$OUT$(<$VPN_CLI_LOG)" != *53abdef128473e22* ]] && ok "discreto: nem o token nem o URL do login no ecra ou no log" || ko "discreto: segredo"
: > $T/front-fail; bg; command rm -f $T/front-fail
(( rc == 0 && $#BA == 3 )) && [[ "$BA[3]" == "$LOGIN" ]] && ok "discreto: se nao der para ativar o browser, reabre o URL a frente" || ko "discreto: recurso (rc $rc)" "$BA / $OUT"
cfg "$FC$PK$SS"$'\nFORTICLIENT_SAML_BACKGROUND=no'; bg
(( rc == 0 && $#BA == 1 )) && [[ "$BA[1]" == "$LOGIN" && "$OUT" == *"complete the login"* ]] && ok "SAML_BACKGROUND=no: abre logo a frente, como antes" || ko "SAML_BACKGROUND=no (rc $rc)" "$BA / $OUT"
cfg "$FC"$'\nFORTICLIENT_SAML_BACKGROUND=talvez'; expect "SAML_BACKGROUND invalido -> 3" 3 $VPN status
reset_fake; print 0.3 > $T/browser-delay
# 8) Dry-run: nem browser, nem listener, nem gateway; config.
: > $T/browser.log; : > $T/saml-req.log
cfg "$FCNU"$'\nFORTICLIENT_AUTH=saml'; expect "SSO: dry-run sem FORTICLIENT_USER -> 11" 11 $VPN up
contains "SSO: dry-run explica o SSO" "sso:        in real mode, POST https://vpn.example.com:4433/saml_login? and login in the system browser (redirect at 127.0.0.1, free port)"
contains "SSO: dry-run diz que o user do EAP e o UID aleatorio" "sso user:   EAP user = fctUID, the same as saml_login's (source: hardware UUID; here the placeholder); the SSO username is informational only; password = SSO tokenid (never shown)"
[[ ! -s $T/browser.log && ! -s $T/saml-req.log && ! -s $T/no-browser.log ]] && ok "SSO: dry-run nao abre o browser nem fala com o gateway" || ko "SSO: dry-run abriu algo"
cfg "$FCNU"; expect "SSO: sem SSO, FORTICLIENT_USER continua obrigatorio no up -> 3" 3 $VPN up
cfg "$FC"$'\nFORTICLIENT_AUTH=kerberos'; expect "SSO: FORTICLIENT_AUTH invalido -> 3" 3 $VPN status
cfg "$FC"$'\nFORTICLIENT_AUTH=saml\nFORTICLIENT_XAUTH=no'; expect "SSO: saml com opcao B -> 3" 3 $VPN status
cfg "$FC"$'\nFORTICLIENT_SAML_REDIRECT_PORT=80'; expect "SSO: porta de redirect < 1024 -> 3" 3 $VPN status
cfg "$FC"$'\nFORTICLIENT_SAML_REDIRECT_PORT=8020'; expect "SSO: porta de redirect 8020 aceite" 4 $VPN status -q
cfg "$FC"$'\nFORTICLIENT_SAML_TIMEOUT=5'; expect "SSO: SAML_TIMEOUT < 10 -> 3" 3 $VPN status
cfg "$FC"$'\nFORTICLIENT_SAML_HTTP_TIMEOUT=0'; expect "SSO: SAML_HTTP_TIMEOUT 0 -> 3" 3 $VPN status
cfg "$FC"$'\nFORTICLIENT_FCTUID=a b'; expect "SSO: FCTUID invalido -> 3" 3 $VPN status
cfg "$FC"$'\nFORTICLIENT_SAML_CA_FILE=rel/ca.pem'; expect "SSO: SAML_CA_FILE relativo -> 3" 3 $VPN status
cfg "$FC"$'\nFORTICLIENT_SAML_TOKEN=abc'; expect "SSO: um token no config e recusado -> 3" 3 $VPN status
cfg "$FC$PK$SS"
OUT=$(realx env VPN_CLI_FCT_SOCKET=$MOCK VPN_CLI_SAML_BASE=https://evil.example VPN_CLI_SAML_OPEN=$T/fakebrowser $VPN up -t 3 2>&1); rc=$?
(( rc == 3 )) && [[ "$OUT" == *"VPN_CLI_SAML_BASE only accepts http(s)://127.0.0.1"* ]] && ok "SSO: base de teste fora do loopback -> 3" || ko "SSO: base de teste (rc $rc)" "$OUT"
# Auxiliar: --base http:// fora de 127.0.0.1 e recusado (TLS obrigatorio no real).
print -rn -- UID-de-teste-0001 | $H saml --base http://example.com --port 0 --timeout 10 >/dev/null 2>&1; (( $? == 2 )) && ok "SSO: auxiliar recusa http:// fora do loopback" || ko "SSO: auxiliar aceitou http://"
( cfg_guard $'FORTICLIENT_MODE=real\nFORTICLIENT_PSK_FROM_KEYCHAIN=no\nFORTICLIENT_PASS_FROM_KEYCHAIN=no\nFORTICLIENT_AUTH=saml' ) >/dev/null; (( $? == 0 )) && ok "guarda dos testes: SSO com base/browser de teste aceite" || ko "guarda SSO (aceite)"
( VPN_CLI_SAML_OPEN=/usr/bin/open cfg_guard $'FORTICLIENT_MODE=real\nFORTICLIENT_PSK_FROM_KEYCHAIN=no\nFORTICLIENT_PASS_FROM_KEYCHAIN=no\nFORTICLIENT_AUTH=saml' ) >/dev/null; (( $? == 99 )) && ok "guarda dos testes: SSO com o browser real recusado" || ko "guarda SSO (browser real)"
[[ ! -s $T/no-browser.log ]] && ok "SSO: o browser de omissao dos testes nunca foi chamado" || ko "SSO: no-browser chamado" "$(cat $T/no-browser.log)"
kill $SAMLPID $SAMLSPID 2>/dev/null; wait $SAMLPID $SAMLSPID 2>/dev/null
cfg "$FC"

print "== 0.16.1 (#12): conta do Keychain isolada por nome do perfil (nao por VPNNAME)"
# Corre AQUI, enquanto o keychain de TESTE $KC/$KCS ainda existe (apagado logo a
# seguir); nunca o keychain do login. Perfis em modo real a ler SO a PSK de $KC
# (PASS do Keychain desligada, XAUTH=no -> sem user nem password). Sem socket, o up
# que passa a PSK sai com 8; o que nao encontra a PSK sai com 3 e nomeia a conta.
sc12=$VPN_CLI_CONFIG; unset VPN_CLI_CONFIG; export VPN_CLI_HOME=$T/phome3; mkdir -p $T/phome3
kc unlock-keychain -p "$KCPW" $KC >/dev/null 2>&1
reset_fake
mkreal() {  # mkreal <perfil> <vpnname> [CHAVE=valor extra...]
  $VPN profile create "$1" FORTICLIENT_VPNNAME="$2" FORTICLIENT_SERVER=gw.example.com \
    FORTICLIENT_MODE=real FORTICLIENT_PSK_FROM_KEYCHAIN=yes FORTICLIENT_PASS_FROM_KEYCHAIN=no \
    FORTICLIENT_XAUTH=no FORTICLIENT_PSK_SERVICE=$KCS FORTICLIENT_PSK_KEYCHAIN=$KC "${@[3,-1]}" >/dev/null 2>&1
}

# (1) Isolamento por omissao: dois perfis com o MESMO VPNNAME ("dup") NAO partilham
#     a conta. A conta por omissao e o nome do perfil, nao o VPNNAME.
mkreal iso-a dup
mkreal iso-b dup
RSOCK=$T/sem-socket expect "iso-a: procura a PSK na conta do nome do perfil -> 3" 3 realx $VPN up -p iso-a -t 2
contains "iso-a: conta = nome do perfil" 'account "iso-a"'
not_contains "iso-a: sem fallback (nada sob VPNNAME)" "old account"
RSOCK=$T/sem-socket expect "iso-b: conta distinta apesar do VPNNAME igual -> 3" 3 realx $VPN up -p iso-b -t 2
contains "iso-b: conta = nome do perfil" 'account "iso-b"'
not_contains "iso-b: nao le a conta de iso-a" 'account "iso-a"'

# (2) Partilha explicita: *_ACCOUNT igual em perfis diferentes -> mesma conta, mesmo segredo.
kc add-generic-password -s $KCS -a conta-partilhada -w "$TPSK" -T /usr/bin/security $KC >/dev/null 2>&1
mkreal sh1 marca-a FORTICLIENT_PSK_ACCOUNT=conta-partilhada
mkreal sh2 marca-b FORTICLIENT_PSK_ACCOUNT=conta-partilhada
RSOCK=$T/sem-socket expect "partilha: sh1 le a conta explicita (passa a PSK, sem socket -> 8)" 8 realx $VPN up -p sh1 -t 2
not_contains "sh1: PSK encontrada" "nao encontrada"
RSOCK=$T/sem-socket expect "partilha: sh2 (outro perfil) le a MESMA conta -> 8" 8 realx $VPN up -p sh2 -t 2
not_contains "sh2: PSK partilhada encontrada" "nao encontrada"

# (3) Compatibilidade: segredo gravado antes de 0.16.1 sob a conta=VPNNAME. O perfil
#     le-o na mesma (fallback) e avisa para migrar.
kc add-generic-password -s $KCS -a velho-vpn -w "$TPSK" -T /usr/bin/security $KC >/dev/null 2>&1
mkreal novo velho-vpn
RSOCK=$T/sem-socket expect "pre-existente: fallback para a old account le a PSK (passa -> 8)" 8 realx $VPN up -p novo -t 2
contains "pre-existente: avisa da old account" "old account"
contains "pre-existente: nomeia o VPNNAME antigo" "velho-vpn"
contains "pre-existente: aponta a conta nova" 'profile name "novo"'
unfunction mkreal
unset VPN_CLI_HOME; export VPN_CLI_CONFIG=$sc12; reset_fake; cfg "$FC"

kc delete-keychain $KC && [[ ! -e $KC ]] && ok "keychain de teste apagado" || ko "keychain de teste ficou"
[[ "$(kc list-keychains -d user)" == "$KL0" ]] && ok "lista de keychains do utilizador intacta no fim" || ko "lista de keychains mudou"

print "== configuracao do CONNECT IKEv2"
cfg "$FC"$'\nFORTICLIENT_ORI_SERVER=x.example'; expect "ORI_SERVER retirado (nao existe na struct) -> 3" 3 $VPN status
cfg "$FC"$'\nFORTICLIENT_VPNNAME='"$(printf 'v%.0s' {1..65})"; expect "VPNNAME com 65 caracteres -> 3" 3 $VPN status
cfg "$FC"$'\nFORTICLIENT_VPNNAME='"$(printf 'v%.0s' {1..64})"; expect "VPNNAME com 64 caracteres aceite" 4 $VPN status -q
cfg "$FC"$'\nFORTICLIENT_USER='"$(printf 'u%.0s' {1..65})"; expect "USER com 65 caracteres -> 3" 3 $VPN status
cfg "$FC"$'\nFORTICLIENT_SERVER='"$(printf 'a%.0s' {1..128})"; expect "SERVER com 128 caracteres -> 3" 3 $VPN status
cfg "$FC"

print "== o socket de controlo nunca foi tocado"
[[ "$(holds)" == "$HOLDS0" ]] && ok "nenhum processo hold dos testes ficou vivo" || ko "ficaram processos hold" "$(holds)"
[[ "$(cat $T/fct-accepts)" == 0 ]] && ok "0 ligacoes ao socket armadilha" || ko "o socket foi aberto $(cat $T/fct-accepts) vezes"
# Controlo positivo: a armadilha deteta mesmo uma ligacao.
python3 -I -c 'import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.close()' $VPN_CLI_FCT_SOCKET
for i in {1..20}; do [[ "$(cat $T/fct-accepts)" == 1 ]] && break; sleep 0.1; done
[[ "$(cat $T/fct-accepts)" == 1 ]] && ok "controlo positivo: a armadilha conta ligacoes" || ko "armadilha nao deteta ligacoes"
command rm -f $VPN_CLI_FCT_SOCKET; wait $TRAP_PID 2>/dev/null
# Inspecao do codigo: o caminho do socket so e usado na definicao, na mensagem
# do dry-run e dentro de fct_send_real (o unico ponto de envio, 0.9.0).
uses=$(awk '/^fct_send_real\(\) \{/{f=1} f&&/^}/{f=0; next} !f&&/FCT_SOCKET/{print NR": "$0}' $VPN | grep -v 'readonly FCT_SOCKET=' | grep -v 'NOTHING sent; the socket \$FCT_SOCKET')
[[ -z "$uses" ]] && ok "FCT_SOCKET so na definicao, no dry-run e em fct_send_real" || ko "usos inesperados de FCT_SOCKET" "$uses"
! grep -nE 'zsh/net/socket|zsocket|(^|[[:space:];|&(])(nc|ncat|socat) |/dev/tcp|python.*socket' $VPN && ok "vpn sem clientes de socket proprios (so o auxiliar)" || ko "vpn tem cliente de socket"
grep -c 'fct_exec "${sargs\[@\]}"' $VPN | grep -qx 1 && ok "um unico ponto que chama o send do auxiliar" || ko "chamadas ao send"
# No auxiliar, as APIs de socket so existem dentro de sendPacket (e do seu readExactly)
# e, desde 0.14.0, no listener do SSO (samlListen/samlPortBusy), que so usa AF_INET
# em 127.0.0.1; o GET ao gateway e o URLSession de samlFetch.
outside=$(awk '/^func (sendPacket|readExactly|samlListen|samlPortBusy|samlFetch)\(/{f=1} f&&/^}/{f=0; next} !f&&/socket\(|connect\(|Darwin\.send|Darwin\.recv|NWConnection|URLSession\(|FileHandle\(forWriting/{print NR": "$0}' $here/../libexec/fct-msg.swift)
[[ -z "$outside" ]] && ok "fct-msg: APIs de rede so em sendPacket/readExactly e no SSO (samlListen/samlPortBusy/samlFetch)" || ko "fct-msg tem APIs de rede fora do send/SSO" "$outside"
saml_net=$(awk '/^func (samlListen|samlPortBusy|samlLoopback)\(/{f=1} f{print} f&&/^}/{f=0}' $here/../libexec/fct-msg.swift)
[[ "$saml_net" != *AF_UNIX* && "$saml_net" != *INADDR_ANY* && $(grep -c 'a.sin_addr.s_addr = inet_addr("127.0.0.1")' <<< "$saml_net") == 1 && "$saml_net" == *"samlLoopback(port)"* && "$saml_net" == *'got.sin_addr.s_addr == inet_addr("127.0.0.1")'* ]] \
  && ok "fct-msg: o listener do SSO so escuta em 127.0.0.1 (nunca AF_UNIX nem INADDR_ANY)" || ko "listener do SSO fora do loopback"
unset VPN_CLI_FCT_SOCKET VPN_CLI_FCT_HOME VPN_CLI_REQUEST_ID

print "== 0.16.0: perfis nomeados (gestao, selecao, isolamento, migracao)"
# Estes testes usam um VPN_CLI_HOME proprio e desligam o VPN_CLI_CONFIG (ficheiro
# exato) para exercitar a resolucao por perfil. Nenhum perfil abre o socket real:
# todos ficam em dry-run (omissao do scaffold) e o status so le o estado local.
PH=$T/phome
saved_config=$VPN_CLI_CONFIG
unset VPN_CLI_CONFIG
export VPN_CLI_HOME=$PH VPN_CLI_FCT_HOME=$T
reset_fake

expect "profile list (vazio) -> 0"        0 $VPN profile list; contains "sugere criar" "fctvpn profile create"
expect "profile (sem sub) = list -> 0"     0 $VPN profile
expect "profile sub desconhecido -> 2"     2 $VPN profile xpto
expect "profile use inexistente -> 3"      3 $VPN profile use nada
expect "config sem perfil nem legado -> 3" 3 $VPN config
expect "-p perfil inexistente -> 3"        3 $VPN status -p nada

# Criar (persiste) e tornar-se ativo por ser o primeiro.
expect "create work -> 0" 0 $VPN profile create work FORTICLIENT_VPNNAME=work-vpn FORTICLIENT_SERVER=gw1.example.com FORTICLIENT_TUNNEL_NET=10.0.0.0/16
[[ -f $PH/profiles/work ]] && ok "perfil work persistido" || ko "perfil work nao persistido"
perms=$(stat -f '%Lp' $PH/profiles/work); [[ "$perms" == 600 ]] && ok "perfil work modo 600" || ko "perfil work modo $perms"
OUT=$($VPN profile current 2>&1); [[ "$OUT" == work ]] && ok "work e o perfil ativo (primeiro)" || ko "ativo != work" "$OUT"

# Segundo perfil nao rouba o ativo.
expect "create casa -> 0" 0 $VPN profile create casa FORTICLIENT_VPNNAME=casa-vpn FORTICLIENT_SERVER=gw2.example.com FORTICLIENT_TUNNEL_NET=10.99.0.0/16 FORTICLIENT_USER=casa.user
OUT=$($VPN profile current 2>&1); [[ "$OUT" == work ]] && ok "ativo continua work apos 2.o create" || ko "ativo mudou" "$OUT"
expect "create duplicado -> 2" 2 $VPN profile create work
expect "create nome invalido -> 2" 2 $VPN profile create ../evil
expect "create backend invalido -> 2" 2 $VPN profile create z --backend wireguard

# list mostra os dois, com * no ativo.
OUT=$($VPN profile list 2>&1)
[[ "$OUT" == *"* work"* && "$OUT" == *"casa"* && "$OUT" == *gw1.example.com* ]] && ok "list mostra perfis e marca o ativo" || ko "list incompleto" "$OUT"

# Descricao do perfil (0.18.0, #14): aparece no 'profile list'.
$VPN profile edit casa FORTICLIENT_DESCRIPTION="VPN de casa" >/dev/null 2>&1
OUT=$($VPN profile list 2>&1)
[[ "$OUT" == *"casa"*"-- VPN de casa"* ]] && ok "list mostra a descricao do perfil" || ko "list sem descricao" "$OUT"

# Paridade: o perfil forticlient expoe 100% das chaves de config.example.
exkeys=("${(@f)$(grep -oE '^[A-Z_][A-Z0-9_]*' $here/../config.example | sort -u)}")
$VPN profile create fort >/dev/null 2>&1
pmiss=()
for k in $exkeys; do
  grep -qE "^$k=" $PH/profiles/fort || pmiss+=("$k")
done
(( ${#pmiss} == 0 )) && ok "paridade: perfil forticlient expoe todas as chaves de config.example" || ko "faltam chaves no perfil" "${pmiss[*]}"
# As chaves avancadas (SAML, PSK/PASS, XAUTH, FCTUID, P12) estao la.
adv=1; for k in FORTICLIENT_SAML FORTICLIENT_SAML_PORT FORTICLIENT_SAML_CA_FILE FORTICLIENT_XAUTH FORTICLIENT_FCTUID FORTICLIENT_P12PATH FORTICLIENT_PSK_SERVICE FORTICLIENT_PASS_SERVICE FORTICLIENT_AUTH; do
  grep -qE "^$k=" $PH/profiles/fort || adv=0
done
(( adv )) && ok "perfil expoe as chaves avancadas do FortiClient" || ko "faltam chaves avancadas"

# Segredos: key that looks like a secret recusada no create e no edit; o Keychain-ref passa.
expect "create com segredo recusado -> 2" 2 $VPN profile create seg FORTICLIENT_PASSWORD=abc
expect "edit com segredo recusado -> 2"   2 $VPN profile edit work FORTICLIENT_PSK=abc
expect "edit Keychain-ref aceite -> 0"     0 $VPN profile edit work FORTICLIENT_PSK_ACCOUNT=conta-work
grep -qE '^FORTICLIENT_PSK_ACCOUNT=conta-work' $PH/profiles/work && ok "edit persistiu a chave" || ko "edit nao persistiu"
# Isolamento: editar work nao mexe em casa.
grep -qE '^FORTICLIENT_VPNNAME=casa-vpn' $PH/profiles/casa && ! grep -qE '^FORTICLIENT_PSK_ACCOUNT=conta-work' $PH/profiles/casa \
  && ok "isolamento: edit de work nao afeta casa" || ko "isolamento failed"
# show redige o utilizador sensivel.
$VPN profile edit work FORTICLIENT_USER=utilizador.teste >/dev/null 2>&1
OUT=$($VPN profile show work 2>&1)
[[ "$OUT" == *"FORTICLIENT_USER=<REDACTED>"* && "$OUT" != *utilizador.teste* ]] && ok "profile show redige o utilizador" || ko "profile show sem redacao" "$OUT"

# up/down/status operam sobre o perfil selecionado, sem misturar estado.
# Um tunel em 10.0.x existe; work (10.0/16) ve-o ligado, casa (10.99/16) nao.
reset_fake; fake ifconfig_extra "$UTUN218"
expect "status -p work (faixa 10.0) -> ligado" 0 $VPN status -p work -q
expect "status -p casa (faixa 10.99) -> desligado" 4 $VPN status -p casa -q
$VPN profile use casa >/dev/null 2>&1
expect "status (ativo=casa) -> desligado" 4 $VPN status -q
$VPN profile use work >/dev/null 2>&1
expect "status (ativo=work) -> ligado" 0 $VPN status -q
# up num perfil dry-run sai com 11 e nao envia nada (estado do perfil selecionado).
reset_fake
expect "up -p casa (dry-run) -> 11" 11 $VPN up -p casa
expect "down -p work (dry-run) -> 11" 11 $VPN down -p work

# Remover: sem -f e sem tty recusa; com -f apaga e limpa o ativo.
expect "rm sem -f (sem tty) -> 2" 2 $VPN profile rm casa
[[ -f $PH/profiles/casa ]] && ok "rm sem -f nao apagou" || ko "rm sem -f apagou"
rmout=$($VPN profile rm -f work 2>&1); rmrc=$?
(( rmrc == 0 )) && ok "rm -f work (ativo) -> 0" || ko "rm -f work rc=$rmrc" "$rmout"
[[ ! -e $PH/profiles/work ]] && ok "rm -f apagou o ficheiro" || ko "rm -f nao apagou"
[[ "$rmout" == *"security delete-generic-password"* ]] && ok "rm da a dica de limpar o Keychain" || ko "rm sem dica" "$rmout"
cur=$($VPN profile current 2>&1); [[ "$cur" == *"no profile"* ]] && ok "ativo limpo apos rm do ativo" || ko "ativo nao limpo" "$cur"

print "== 0.19.0: assistente interativo (profile create -i)"
# O assistente le as respostas do stdin. O caminho (nº de perguntas) muda com
# AUTH/ADDR/Keychain, por isso conta-se para cada conjunto de seeds e alimenta-se
# esse nº de Enters + a confirmacao. VPNNAME/SERVER semeados para a contagem nao
# ter reperguntas (os unicos defaults invalidos sao os obrigatorios vazios).
iwiz_count() {   # seeds... -> nº de perguntas
  # NB: as chavetas agrupam o `repeat` para o pipe nao o repetir (em zsh,
  # `repeat N cmd | x` repetiria todo o pipeline).
  { repeat 300 print -- '' } | $VPN profile create -i __wc "$@" 2>&1 \
    | grep -oE '\([A-Z_][A-Z0-9_]*\) \[' | wc -l | tr -dc 0-9
  command rm -f $PH/profiles/__wc 2>/dev/null
}
iwiz() {   # NOME CONFIRMA SEED... : aceita todos os defaults, confirma s/n
  local name=$1 confirm=$2; shift 2
  local n; n=$(iwiz_count "$@")
  { repeat $n print -- ''; print -- "$confirm" } | $VPN profile create -i "$name" "$@" 2>&1
}

# (1) create -i SEM nenhum CHAVE=valor: VPNNAME/SERVER digitados posicionalmente.
n=$({ repeat 300 print -- '' } | $VPN profile create -i __c2 FORTICLIENT_VPNNAME=x FORTICLIENT_SERVER=gw.ex.com 2>&1 | grep -oE '\([A-Z_][A-Z0-9_]*\) \[' | wc -l | tr -dc 0-9)
command rm -f $PH/profiles/__c2 2>/dev/null
OUT=$({ print -- ''; print -- iwvpn; print -- gw.iw.example; repeat $((n-3)) print -- ''; print -- y } | $VPN profile create -i iw 2>&1); rc=$?
(( rc == 0 )) && [[ -f $PH/profiles/iw ]] && ok "create -i sem KV grava o perfil" || ko "create -i nao gravou (rc=$rc)" "$OUT"
grep -qE '^FORTICLIENT_VPNNAME=iwvpn$' $PH/profiles/iw && grep -qE '^FORTICLIENT_SERVER=gw.iw.example$' $PH/profiles/iw \
  && ok "create -i gravou VPNNAME/SERVER digitados" || ko "valores digitados nao gravados" "$(cat $PH/profiles/iw 2>&1)"
$VPN profile show iw >/dev/null 2>&1 && ok "perfil do assistente e valido" || ko "perfil do assistente invalido"
OUT=$($VPN profile current 2>&1); [[ "$OUT" == iw ]] && ok "assistente: perfil fica ativo (era o 1.o)" || ko "ativo != iw" "$OUT"

# (2) Cobertura: o assistente pergunta 100% das chaves do config.example, menos as
# derivadas (MODE/AUTH/XAUTH, que ja nao sao perguntadas desde o #17). Alguns prompts
# sao condicionais ao ramo SSO, por isso corre-se os dois ramos e junta-se a saida:
#   SSO=yes cobre os campos de SSO e o FCTUID; SSO=no+username cobre USER e PASS_*.
# Modo manual para incluir ADDR_IP/ADDR_MASK. BACKEND e as derivadas nao sao perguntadas.
OUT_SSO=$(iwiz covA y FORTICLIENT_VPNNAME=cova FORTICLIENT_SERVER=gw.cov.example FORTICLIENT_SAML=yes FORTICLIENT_ADDR_MODE=manual FORTICLIENT_ADDR_IP=10.1.2.3)
OUT_CLS=$(iwiz covB y FORTICLIENT_VPNNAME=covb FORTICLIENT_SERVER=gw.cov.example FORTICLIENT_SAML=no FORTICLIENT_USER=covuser FORTICLIENT_ADDR_MODE=manual FORTICLIENT_ADDR_IP=10.1.2.3)
OUT="$OUT_SSO"$'\n'"$OUT_CLS"
miss=()
auto=(BACKEND FORTICLIENT_MODE FORTICLIENT_AUTH FORTICLIENT_XAUTH)
for k in "${(@f)$(grep -oE '^[A-Z_][A-Z0-9_]*' $here/../config.example | sort -u)}"; do
  (( ${auto[(Ie)$k]} )) && continue
  [[ "$OUT" == *"($k) ["* ]] || miss+=("$k")
done
(( ${#miss} == 0 )) && ok "assistente pergunta 100% das chaves nao-derivadas (SSO e classico, ADDR_IP/MASK no manual)" || ko "assistente nao cobre todas" "${miss[*]}"

# (3) Valor semeado flui pelo Enter e o ficheiro nao fica com linhas duplicadas.
iwiz dh y FORTICLIENT_VPNNAME=dhv FORTICLIENT_SERVER=gw.dh.example FORTICLIENT_P1_DHGROUP=14 >/dev/null 2>&1
[[ "$(grep -c '^FORTICLIENT_P1_DHGROUP=' $PH/profiles/dh)" == 1 ]] && grep -qE '^FORTICLIENT_P1_DHGROUP=14$' $PH/profiles/dh \
  && ok "assistente: valor semeado flui, chave com digito sem duplicar" || ko "dup ou valor errado" "$(grep DHGROUP $PH/profiles/dh 2>&1)"
dups=$(grep -oE '^[A-Z_][A-Z0-9_]*=' $PH/profiles/dh | sort | uniq -d)
[[ -z "$dups" ]] && ok "perfil do assistente sem linhas duplicadas" || ko "linhas duplicadas" "$dups"

# (4/5) Validacao em tempo real: VPNNAME invalido e reperguntado e corrigido.
n=$(iwiz_count FORTICLIENT_SERVER=gw.rp.example FORTICLIENT_VPNNAME=seedok)
OUT=$({ print -- ''; print -- 'nome invalido'; print -- boa-vpn; repeat $((n-2)) print -- ''; print -- y } | $VPN profile create -i rp FORTICLIENT_SERVER=gw.rp.example 2>&1)
grep -qE '^FORTICLIENT_VPNNAME=boa-vpn$' $PH/profiles/rp && [[ "$OUT" == *invalid* ]] \
  && ok "assistente: valor invalido e reperguntado ate ser valido" || ko "repergunta/validacao failed" "$OUT"

# (6) Segredos: a seccao so pede referencias ao Keychain; o ficheiro nunca tem o
# segredo; o utilizador sensivel e redigido no prompt e no resumo (nunca em claro).
OUT=$(iwiz sec y FORTICLIENT_SAML=no FORTICLIENT_VPNNAME=secv FORTICLIENT_SERVER=gw.sec.example FORTICLIENT_USER=segredo.user)
[[ "$OUT" == *"Keychain references only"* ]] && ok "assistente: segredos so por referencia" || ko "seccao de segredos" "$OUT"
grep -qiE '^(FORTICLIENT_)?(PSK|PASSWORD|SECRET|TOKEN)=' $PH/profiles/sec && ko "perfil do assistente tem segredo!" "$(cat $PH/profiles/sec 2>&1)" || ok "perfil do assistente sem chaves de segredo"
[[ "$OUT" == *"FORTICLIENT_USER=<REDACTED>"* && "$OUT" != *segredo.user* ]] && ok "assistente nao mostra o utilizador em claro" || ko "assistente vaza o utilizador" "$OUT"

# (7) Cancelar no resumo ('n') nao grava nada.
OUT=$(iwiz cancelme n FORTICLIENT_VPNNAME=cv FORTICLIENT_SERVER=gw.c.example)
[[ "$OUT" == *cancelled* && ! -e $PH/profiles/cancelme ]] && ok "assistente: 'n' no resumo nao grava" || ko "cancelamento failed" "$OUT"

# (8) --interactive (forma longa) e recusa de nome existente antes de ler o stdin.
iwiz lf y FORTICLIENT_VPNNAME=lfv FORTICLIENT_SERVER=gw.lf.example >/dev/null 2>&1
[[ -f $PH/profiles/lf ]] && ok "assistente grava um 2.o perfil (lf) sem roubar o ativo" || ko "lf nao gravou"
OUT=$($VPN profile current 2>&1); [[ "$OUT" == iw ]] && ok "assistente: ativo continua 'iw' apos 2.o create" || ko "ativo mudou" "$OUT"
expect "create -i nome existente -> 2" 2 $VPN profile create -i iw
expect "create --interactive backend invalido -> 2" 2 $VPN profile create --interactive z --backend wireguard

# Compatibilidade: config unico legado continua a funcionar e migra para 'default'.
PH2=$T/phome2; export VPN_CLI_HOME=$PH2; mkdir -p $PH2
print -r -- $'BACKEND=forticlient\nFORTICLIENT_VPNNAME=legado\nFORTICLIENT_SERVER=gw.legado.example\nFORTICLIENT_PSK_FROM_KEYCHAIN=no\nFORTICLIENT_PASS_FROM_KEYCHAIN=no' > $PH2/config; chmod 600 $PH2/config
expect "legado: config le o ficheiro unico -> 0" 0 $VPN config; contains "legado aponta ao config antigo" "$PH2/config"
OUT=$($VPN profile list 2>&1); [[ "$OUT" == *"legacy config"* ]] && ok "list deteta o config legado" || ko "list sem legado" "$OUT"
expect "migrate -> 0" 0 $VPN profile migrate
[[ -f $PH2/profiles/default && ! -e $PH2/config ]] && ok "migrate moveu legado -> perfil default" || ko "migrate nao moveu"
OUT=$($VPN profile current 2>&1); [[ "$OUT" == default ]] && ok "apos migrate o ativo e 'default'" || ko "ativo != default" "$OUT"
expect "migrate de novo (nada a migrar) -> 3" 3 $VPN profile migrate

# VPN_CLI_CONFIG (ficheiro exato) tem prioridade e ignora perfis.
VPN_CLI_CONFIG=$PH2/profiles/default $VPN -h >/dev/null 2>&1   # nao deve rebentar
OUT=$(VPN_CLI_CONFIG=$T/forcado $VPN config 2>&1); [[ "$OUT" == *"$T/forcado"* ]] && ok "VPN_CLI_CONFIG forca o ficheiro (ignora perfis)" || ko "VPN_CLI_CONFIG ignorado" "$OUT"

unset VPN_CLI_HOME VPN_CLI_FCT_HOME
export VPN_CLI_CONFIG=$saved_config
reset_fake

print "== log"
grep -q '\[ERROR\]' $VPN_CLI_LOG && grep -q '\[INFO\]' $VPN_CLI_LOG && ok "log escrito" || ko "log"

print "\n$pass ok, $fail falhas"
(( fail == 0 ))

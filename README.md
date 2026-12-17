# vpn-cli

Comando `vpn` (zsh, macOS) para ligar, desligar e consultar a VPN por linha
de comando. Desde a **0.17.0 o `vpn` é dedicado ao FortiClient**: o backend
`scutil` (IKEv2 nativo do macOS) foi removido. O núcleo (configuração, espera
com timeout, verificação de rota e DNS, deteção do FortiClient, códigos de
saída, log) é independente do motor que monta o túnel; o motor é um
**backend**, e a arquitetura de backends mantém-se para evolução futura.

| Backend  | Protocolo                                      | Como liga                                 |
|----------|------------------------------------------------|-------------------------------------------|
| `forticlient` | Perfil do FortiClient, pelo socket de controlo dele | Simulado por omissão; **envio real desde a 0.9.0** (`FORTICLIENT_MODE=real`); 1.ª tentativa supervisionada feita (aceite, túnel não subiu, §16); a 0.10.0 lê o resultado da negociação; 2ª tentativa: grupo DH da fase 1 errado (5 em vez de 20), corrigido na 0.11.0 (§20.4a); 3ª tentativa: IKE_SA_INIT ok, faltava a PSK, lida do Keychain desde a 0.12.0; 4ª: IKE_AUTH ok, EAP-MSCHAPv2 com erro 691 (password marcador), password do Keychain desde a 0.13.0; SSO/SAML pelo browser do sistema desde a 0.14.0 (`FORTICLIENT_AUTH=saml`; UID sempre presente desde a 0.14.1; redirect `?tokenid=&username=` desde a 0.14.2; user do EAP = `fctUID` da máquina desde a 0.14.5, §35) |

Estado do projeto (14/12/2026): o app é próprio, sem pedidos ao administrador
do FortiGate. O gateway `vpn.example.com` não expõe SSL-VPN (#4), por
isso o backend `openfortivpn` foi retirado na versão 0.3.0. O próximo motor
previsto é pilotar o FortiClient (caminho C-a): o backend `forticlient`
existe desde a 0.4.0 (protocolo final na 0.4.1), em modo simulado até à 0.8.x (ver abaixo).
A 0.5.0 fecha as reservas do qa (`docs/revisao-qa-forticlient.md`, D1 a D9). A
0.6.0 monta o corpo do CONNECT no formato real fechado pelo security
(`re-fctctld.md` §11: struct C `ipsec_conn_config`) e fecha as resalvas R1 a R4
(`docs/revisao-qa-forticlient-v050.md`). A 0.7.0 preenche o CONNECT com os
valores do perfil real (§12.1), torna o `xauth_enabled` configurável
(`FORTICLIENT_XAUTH`) e reduz o DISCONNECT ao único campo que o `fctctld` lê
(§12.3, 148 bytes). A observação só-de-tamanhos do CEO confirmou a struct
completa (§12.4). A 0.8.0 corrige os offsets do CONNECT a partir de `proposals`
(validação do security, §13: o §12.1 estava ~0x400 bytes ao lado) e preenche a
fase 2 (`ipsec_settings`). A 0.9.0 implementa o envio real (autorizado pelo
CEO), testado **só contra um mock**: a primeira tentativa contra o `fctctld`
é um passo supervisionado do CEO, com o runbook do chief. Nessa tentativa o
`fctctld` aceitou o CONNECT (`code=1`), mas o túnel não subiu, e o cliente
fechava o socket logo após essa 1.ª resposta (§16). A 0.10.0 fica a ler no
mesmo socket até ao resultado da negociação (p1up, p1down, racoon_error ou
endereço) e mostra a razão da falha, redigida.

## Instalação

```sh
mkdir -p ~/.local/bin
ln -sf "$PWD/bin/vpn" ~/.local/bin/vpn          # ~/.local/bin tem de estar no PATH
vpn profile create trabalho                      # cria o 1.º perfil (fica logo ativo) e abre a edição
vpn profile edit trabalho                        # ou: vpn profile edit trabalho CHAVE=valor ...
vpn config                                       # valida e mostra a configuração efetiva do perfil ativo
```

A partir da 0.16.0 o `vpn` tem **vários perfis** (ver [Perfis](#perfis-várias-ligações)):
cada um é um ficheiro em `~/.config/vpn-cli/profiles/<nome>` (modo 600) e o perfil
ativo fica em `~/.config/vpn-cli/active`. Quem já tinha o ficheiro único
`~/.config/vpn-cli/config` (anterior à 0.16.0) **continua a funcionar** sem mudar
nada; para passar a perfis, corra `vpn profile migrate` (converte-o no perfil
`default`). O molde `config.example` serve de referência das chaves.

### Backend `forticlient`

Controla um perfil que já existe no FortiClient através do socket de controlo
que o FortiTray usa (`/var/run/fctvpnctrl.sock`). O protocolo foi mapeado por
engenharia reversa estática (`docs/re-fctctld.md`, secções 10 a 12): socket
UNIX cru (sem WebSocket) e cabeçalho de 20 bytes. O corpo do CONNECT é a
**struct C `ipsec_conn_config` completa** (0x72ac = 29356 bytes,
zero-preenchida), que o `fctctld` copia com um único `memcpy` de comprimento
fixo a partir do byte 0x14; não há NSKeyedArchiver neste canal (§11.1). O
corpo do DISCONNECT é só o `server` (128 bytes, §12.3).

Cabeçalho (little-endian):

| Offset | Campo | Valor |
|---:|---|---|
| 0 | `int32` comprimento total | connect `0x72c0` (29376 = 20 + 29356); disconnect `0x94` (148 = 20 + 128) |
| 4 | `int32` kind | `0` (canal ipsec_control) |
| 8 | `int32` msgtype | `1` connect, `5` disconnect |
| 12 | `uint64` request_id | microssegundos desde 1970, entre 0 e 2^63-1. **É escrito** (não é zero); o servidor não lê os offsets 12 e 16 (§10.5, §11.5) |

Campos do CONNECT (offsets absolutos no pacote, §11.2, §12.1 e, a partir de
`dh_groups_new`, os corrigidos do §13). Os valores
são os do perfil real `example-vpn` (§12.1/§12.2); todos os outros bytes
ficam a zero:

| Offset | Campo | Tipo | Valor | Origem do valor |
|---:|---|---|---|---|
| 0x014 | `server` | `char[128]` | host de `FORTICLIENT_SERVER`, sem porta | config (o `fctctld` resolve-o) |
| 0x094 | `user` | `char[65]` | `FORTICLIENT_USER` (`<REDIGIDO>` no modo simulado); só na opção A | config |
| 0x0d5 | `password` | `char[129]` | marcador `x` (nunca um segredo); só na opção A | §12.2: portão local do `fctctld` |
| 0x158 / 0x15c | `auth_method` / `cert_storage` | `uint32` | 0 / 0 | perfil + disassembly (confirmado) |
| 0x160 | `preshared_key` | `char[81]` | vazio | segredo: nunca daqui |
| 0x4760 | `adv_settings_enabled` | `uint32` | 1 | default do `_ipsec_init_conn_config` (confirmado) |
| 0x4764 / 0x4768 | `ike_version` / `ike_eap_method` | `uint32` | 2 / 0 | perfil (§12.1) |
| 0x476c | `external_browser` | `uint32` | 0 (`FORTICLIENT_EXTERNAL_BROWSER`) | perfil + config |
| 0x4770 | `fido_auth` | `uint32` | 0 | perfil |
| 0x4774 / 0x4778 | `sso_enabled` / `ike_saml_port` | `uint32` | 1 / 4433 (`FORTICLIENT_SAML`, `FORTICLIENT_SAML_PORT`) | perfil + config |
| 0x477c | `exg_mode` | `char[16]` | `aggressive` | perfil (tamanho confirmado, §13.1) |
| 0x478c | `dh_group` | `uint32` | 20 | perfil |
| 0x4790 | `dh_groups_new` | `char[0x200]` | `20` (string) | **0.11.0:** é a string do grupo DH da fase 1 que o `fctctld` escreve no `iked.conf` (`iked_conf_gen_config_file`, struct+0x477c). Vazia, o `fctctld` assume `"5"` (MODP_1536): foi o que falhou na 2ª tentativa real (§20.4a) |
| 0x4990 | `proposals` | `char[0x200]` | `AES128\|SHA1,AES256\|SHA256` | perfil |
| 0x4b90 | `key_life` | `uint32` | 86400 | perfil |
| 0x4b94…0x4ba0 | `dpd_enabled`, `natt_enabled`, `sase_mode_enabled`, `transport_mode` | `uint32` | 1, 1, 0, 0 | perfil |
| 0x4ba4 / 0x4ba8 | `udp_port` / `tcp_port` | `uint32` | 4500 / 443 | perfil |
| 0x4bac | *(oculto)* | `uint32` | 0 | recomendação do security (§13.2) |
| 0x4bb0 | `xauth_enabled` | `uint32` | 1 (opção A) ou 0 (opção B), `FORTICLIENT_XAUTH` | §12.2 (decisão na PoC real) |
| 0x4bb4 | `vip_enabled` | `uint32` | 1 | perfil |
| 0x4bb8 | *(oculto, provável `vip_type`)* | `uint32` | 0 | recomendação do security |
| 0x4bbc | `mode_cfg_enabled` | `uint32` | 1 | perfil |
| 0x4eac | `local_id` | `char[0x100]` | vazio | sem valor no perfil (§13.3) |
| 0x4fb0 | `p2_proposals` (fase 2) | `char[0x200]` | `AES128\|SHA1,AES256\|SHA256` | perfil |
| 0x51b0 | `p2_dh_group` | `uint32` | 20 | perfil; **lido pelo `fctctld`** |
| 0x51d4 / 0x51d8 | `p2_key_life` / `p2_key_life_kbytes` | `uint32` | 43200 / 5120 | perfil; **lidos pelo `fctctld`** |
| 0x51dc / 0x51e0 | `p2_replay_detection_enabled` / `p2_pfs_enabled` | `uint32` | 0 / 1 | perfil |
| 0x71f0 | `vpnname` | `char[65]` | `FORTICLIENT_VPNNAME` (o perfil tem de existir) | config |

Os campos marcados "perfil" replicam o perfil real por analogia: a validação
local do `fctctld` não os lê (§12.2), por isso o risco de os copiar é baixo. Os
offsets a partir de `dh_groups_new` vêm do §13 (export do `fcconfig`, traduzido
por duas âncoras independentes). Na 0.7.0 estavam ~0x400 bytes ao lado: o
`proposals` caía em `dh_groups_new` e `key_life`…`mode_cfg_enabled` dentro de
`local_id`. A fase 2 é preenchida porque o `fctctld` lê pelo menos `dh_group`,
`key_life` e `key_life_kbytes` (§13.3).

- **`xauth_enabled` (`FORTICLIENT_XAUTH`, §12.2):** com `adv_settings_enabled=1`,
  o `fctctld` só exige `user` e `password` não vazios quando `xauth_enabled=1`.
  - `yes` (omissão, **opção A**, a que o security recomenda tentar primeiro):
    `xauth_enabled=1`, o `user` do config e a password marcador `x`. O `up`
    exige `FORTICLIENT_USER` (sem ele: código 3); `status`, `down` e `config`
    funcionam sem ele.
  - `no` (**opção B**): `xauth_enabled=0`, sem `user` nem `password`.

  Qual das duas funciona do lado do FortiGate só a PoC real o dirá.
- `ori_server` e `p12path` **não existem** nesta struct (são do ramo SSL-VPN,
  §11.2): saíram do connect e `FORTICLIENT_ORI_SERVER` deixou de ser uma chave
  válida.
- **Disconnect (5):** cabeçalho + `server` (0x14, `char[128]`), 148 bytes no
  total. O handler 5 só lê o `server` (para o log); desliga a sessão que já
  tem registada (§12.3). `vpnname` já não vai.
- **Tamanhos:** cada string leva o terminador NUL, por isso o máximo é o
  tamanho menos 1 (`server` 127, `user` e `vpnname` 64); o config e o auxiliar
  recusam valores maiores.
- **Estado:** o protocolo não tem mensagem de estado; `status` lê sempre o
  estado localmente.

> **Guarda de tamanho (segurança, §11.5 e §12.3).** O `fctctld` corre como root
> e lê um tamanho fixo a partir do byte 0x14 sem validar o que recebeu: um
> CONNECT com menos de 0x72c0 bytes ou um DISCONNECT com menos de 0x94 fá-lo-ia
> ler fora do buffer. Por isso o `vpn` só emite o tamanho exato de cada
> mensagem. O auxiliar só produz esse tamanho (e recusa outros msgtypes), e
> `fct_assert_sendable` confirma o tamanho exato (29376 ou 148), o comprimento
> declarado no offset 0 e o msgtype no offset 8 duas vezes: logo depois de
> montar, e de novo dentro de `fct_send_real`, no último ponto antes do socket.
> Um pacote que não passe é recusado com o código 1. A mensagem diz "curto
> demais" quando o pacote é curto e "tamanho inválido" quando é maior.

**Modo simulado (omissão, `FORTICLIENT_MODE=dry-run`):** `vpn up` e `vpn down`
mostram a mensagem que enviariam (cabeçalho, corpo descodificado e bytes em
hexadecimal) e saem com o código 11. O socket nunca é aberto.

**Modo real (`FORTICLIENT_MODE=real`, 0.9.0):** `vpn up`/`vpn down` montam a
mesma mensagem e enviam-na ao `fctctld`:

1. O auxiliar é recompilado da fonte para um diretório privado (a cache nunca
   é usada, R1).
2. A guarda de tamanho corre três vezes antes do envio: depois de montar, em
   `fct_send_real` e dentro do `fct-msg send`, antes do `connect()`.
3. O socket tem de existir e ser um socket. No caminho por omissão
   (`/var/run/fctvpnctrl.sock`) tem também de ser do **root**: outro dono seria
   um processo a fazer-se passar pelo FortiClient (código 9, nada enviado).
4. `fct-msg send` abre-o como `AF_UNIX SOCK_STREAM` cru (§9.0), escreve o
   pacote inteiro (CONNECT 29376 B, DISCONNECT 148 B) e espera a 1.ª resposta
   até `FORTICLIENT_REPLY_TIMEOUT` segundos (omissão 5). No CONNECT (0.10.0,
   §16) continua a ler **no mesmo socket** (`--listen`) até um evento decisivo,
   eof, `CONNECT_TIMEOUT` segundos desde o envio, ou 64 mensagens / 1 MiB. Só
   então fecha. O DISCONNECT lê só a 1.ª resposta.
5. O estado continua a ser lido localmente: o `up` espera pela `utun` do perfil
   no tempo que sobra de `CONNECT_TIMEOUT`, que conta o `up` inteiro, escuta
   incluída. Com `FORTICLIENT_AUTH=saml` (0.14.0), a espera pelo login no browser
   não conta: tem o seu `FORTICLIENT_SAML_TIMEOUT`. Sem
   túnel no fim, código 5 e "a tentativa pode continuar".

O pacote real leva o `FORTICLIENT_USER` (opção A) e chega ao auxiliar só por
stdin: o argv do `fct-msg send` tem só `--socket`, `--timeout` e `--listen`.
O log regista o tipo, o tamanho e o resumo das respostas (número, sequência
`msgtype:code` e motivo de paragem). Para p1down e racoon_error regista também
a razão, redigida. Nunca regista o pacote, o SHA-256 dele (o utilizador seria
adivinhável), o corpo cru das respostas nem o utilizador.

**Respostas do `fctctld` (0.10.0, §16.1).** Todas as respostas conhecidas
usam a mesma struct: `msgtype` 6, 5148 bytes, e o 1.º `int32` do corpo é o
código do evento. A 1.ª chega logo; as outras chegam depois, enviadas pela
thread de ligação **no mesmo socket**:

| `code` (msgtype 6) | Evento | Resultado no `vpn up` |
|---|---|---|
| 1 | aceite, a negociar | **não é sucesso**; continua a ler. Se não vier mais nada: túnel na faixa dá 0, nada até ao timeout dá **5** |
| 8 | Phase 1 estabelecida (p1up) | **não fecha** o socket (o `fctctld` pode abortar se o fd fechar); continua até eof, falha ou prazo; depois o estado local confirma a `utun` (0, ou 5 sem túnel) |
| 4 | Phase 1 em baixo (p1down) | código **1**, com a razão do corpo |
| 6 | erro do racoon/iked | código **1**, com a razão do corpo |
| 3 | o `fctctld` terminou a ligação (§19), sem texto. Motivo no 2.º `int32`: `0` a pedido, `-104` Phase 1 em baixo **ou o temporizador de 123 s**, `-112` endereço interno inválido, `-105` servidor não resolvido | código **1** com o motivo; no `down` é só informação |

A razão é a string C que começa no byte 0x4 do corpo (§18.1), lida até ao
1.º NUL dentro de uma janela de 0x400 bytes e mostrada até 512 caracteres.
O p1down traz ainda um `int32` no byte 0x404, mostrado como "detalhe". O
utilizador configurado é tapado (`<REDIGIDO>`) sem distinguir maiúsculas, e
também a parte local do email. O resto do corpo nunca sai do auxiliar.

**Respostas noutro `msgtype` (interpretação provisória da 0.9.0).** O §10.5 só
diz que a resposta tem o cabeçalho de 20 bytes e um corpo. Para estas
mantém-se:


| Resposta | Resultado |
|---|---|
| nenhuma (o servidor fecha, ou nada chega no timeout) | segue; o estado local decide |
| corpo a começar por um `int32` ≥ 0 | aceite; o estado local decide |
| `-15` ao connect | código **3**: o `fctctld` pediu credenciais (§12.2); confirmar `FORTICLIENT_USER` ou tentar `FORTICLIENT_XAUTH=no` |
| outro valor negativo ao connect | código **1** ("recusou o connect (código N)") |
| valor negativo ao disconnect (por ex. `-1`, sem sessão, §12.3) | aviso; o estado local decide |
| texto com `fail`, `error`, `can not`, `cannot`, `invalid`, `must` ou `not ` | código **1**, com o texto (o utilizador é redigido) |
| outro texto | mostrado; o estado local decide |
| cabeçalho ou corpo truncado, comprimento < 20 ou > 64 KiB (em qualquer das mensagens) | código **1** |

Outros erros do envio: socket inexistente, ou ninguém a escutar → código **8**;
sem permissão no socket → **9**.

- **Estado:** só por leitura e só do **nosso** túnel: `Connected` quando há uma
  `utun` com endereço dentro de `FORTICLIENT_TUNNEL_NET` (por omissão
  `10.0.0.0/16`). Um `iked` ou um serviço NE do FortiClient sozinhos não
  contam: podem ser de outro perfil, e `status` mostra-os como "túnel ATIVO de
  outro perfil", sem o aviso de "dois túneis". Com o estado `Connected`, o texto
  e o JSON (`forticlient_active: true`) dão sempre o túnel como ativo e deste
  backend, também com uma faixa personalizada. Limite: o protocolo não tem
  mensagem de estado, por isso outro perfil com a mesma faixa de endereços seria
  indistinguível.
- **Segredos:** a password nunca vem do config (chaves com `PASS` são
  recusadas) e o Keychain não é lido. A `password` da opção A é só o marcador
  `x` (§12.2: o segredo real não vai neste campo); o `preshared_key` fica vazio. O log só regista o tipo, o tamanho e o SHA-256 de cada
  mensagem, nunca o conteúdo.
- **Utilizador da rede:** é sensível. Aparece **sempre** como `<REDIGIDO>`: na
  mensagem, em `vpn config`, em `vpn profile show`, em `vpn fcprofile show`, e nunca vai para o log.
- **Campos só por stdin:** o `vpn` passa os campos ao auxiliar por stdin
  (registos `chave=valor` separados por NUL), e no modo real também o pacote ao
  `send`. Os argumentos só levam números (`--kind`, `--msgtype`,
  `--request-id`) e, no `send`, o caminho do socket e o timeout, por isso nada
  sensível aparece em `ps`. O auxiliar recusa campos em argumento.
- **Auxiliar:** `libexec/fct-msg.swift` monta o pacote (`build`), lê-o de
  volta e confirma o zero-fill (`parse`), publica o mapa de campos (`layout`) e,
  só no modo real, envia o pacote e lê a resposta (`send`, o único código com
  socket). No modo simulado o `vpn` compila-o uma vez com
  `swiftc` para `~/Library/Caches/vpn-cli/` (o nome inclui o SHA-256 da fonte);
  exige as Command Line Tools do Xcode. A compilação corre sempre num
  diretório privado `.fct-build.XXXXXX`, apagado mesmo se o `vpn` for
  interrompido (INT, TERM ou HUP: o `swiftc` é terminado); restos com mais de
  60 minutos (por exemplo depois de um `kill -9`) são apagados no arranque seguinte.
- **Integridade do auxiliar:** antes de cada execução, a cache tem de ser um
  diretório seu, sem link e sem escrita para grupo/outros (senão: código 8).
  O binário e o manifesto `<binário>.sha256`, escrito na compilação, têm de ser
  seus e sem escrita g/o; o binário tem de ser Mach-O e o seu SHA-256 tem de
  ser o do manifesto. Se não conferir, o binário é apagado e recompilado, nunca
  executado. Limite: quem já corre com o seu utilizador pode reescrever o
  binário e o manifesto, tal como pode reescrever o próprio `bin/vpn`. Por
  isso, **no modo real a cache nunca é usada**: o auxiliar é recompilado da
  fonte a cada envio, num diretório privado apagado à saída.
- **Certificado (`FORTICLIENT_P12PATH`):** não entra no CONNECT PSK/SAML (fica
  para a autenticação por certificado, em união com `preshared_key`). Caminho
  absoluto sem `.`, `..` ou `//`. No modo real tem também de ser um ficheiro
  regular seu, num caminho canónico **sem links em nenhum componente**
  (`/var/…` tem de ser escrito `/private/var/…`), com modo exatamente 600 ou 400.
- **Criar/configurar ligação:** `vpn fcprofile show` gera o plist para
  `fcconfig -o importvpn` (servidor, utilizador, IKEv2, SAML, porta SAML,
  browser externo), sem segredos. `vpn fcprofile apply` é recusado (código 9):
  importar altera o FortiClient e precisa de autorização. (Não confundir com
  `vpn profile …`, que gere os perfis nomeados do próprio `vpn`.)

**Ainda em aberto** (marcado `TODO(security)` no código):

| O quê | Onde | Valor usado |
|---|---|---|
| **`xauth_enabled`: opção A ou B** (§12.2). Decide-se na PoC real | `FORTICLIENT_XAUTH` | A (`1`, user + marcador) |
| Consumo real de `sso_enabled`, `ike_saml_port` e dos outros `ike_settings` (fora da validação local) | `fct_fields` em `bin/vpn` | cópia do perfil (§12.1) |
| Função dos campos ocultos `0x4bac` e `0x4bb8` (§13.2) | — | a zero |
| Ramos exatos das comparações do `fctctld` sobre a fase 2 (`cmpl $0x12/$0x13`, §13.3) | — | valores do perfil |
| Offsets 12 e 16 do cabeçalho: o servidor não os lê (§10.5) | `HEADER_SLOTS` em `libexec/fct-msg.swift` | `request_id` (inofensivo; 0 também serviria) |
| Estrutura de topo do plist do `importvpn` | `be_forticlient_cmd_fcprofile` | um perfil num dicionário |
| Se um túnel já ativo sobrevive ao fecho do socket de controlo no fim do `vpn up`. A RE (§18.2) não encontrou nenhum cancelamento; falta confirmar na prática | `sendPacket` | fecha; o estado local decide |
| O `code=3` é difundido a **todas** as sessões abertas no `fctctld` (§19). Se a GUI estiver a ligar ou a desligar outra ligação ao mesmo tempo, o `up` pode receber o code=3 dela | — | aceite: com um túnel do FortiClient ativo o `up` já recusa (7) |
| Respostas noutro `msgtype` que não o 6 | `fct_reply_map` em `bin/vpn` | interpretação provisória da 0.9.0 |

Para o import, os segredos do perfil (`preshared_key`, `password`) são campos
de texto do FortiClient: no envio real viriam do nosso Keychain, escritos no
ficheiro de import só no instante de o entregar ao `fcconfig` e apagados logo
a seguir. Hoje são omitidos.

## Uso

```sh
vpn up                # liga, espera por "Connected", verifica rota e DNS
vpn up -t 120         # timeout próprio (segundos)
vpn up -p trabalho    # opera sobre o perfil "trabalho" (sem -p usa o perfil ativo)
vpn down              # desliga e espera por "Disconnected"
vpn status            # estado + deteção do túnel FortiClient
vpn status --json     # {"backend":…,"state":…,"forticlient_active":…,"forticlient_detail":…}
vpn status -q && echo ligado
vpn config            # valida a configuração (do perfil ativo, ou -p <nome>)
vpn fcprofile show    # forticlient: plist do perfil para fcconfig -o importvpn
vpn help              # inclui a lista de backends
```

### Perfis (várias ligações)

Cada ligação é um **perfil** nomeado. `up`, `down`, `status` e `config` operam
sobre o **perfil ativo**, ou sobre o que se indicar com `-p <nome>`.

```sh
vpn profile list                     # lista os perfis (* marca o ativo)
vpn profile create <nome> [-i|--interactive] [--backend forticlient] [--use] [CHAVE=valor ...]
vpn profile edit <nome> [CHAVE=valor ...]   # sem chaves abre o $EDITOR
vpn profile use <nome>               # define o perfil ativo
vpn profile show [<nome>]            # configuração efetiva (o utilizador aparece redigido)
vpn profile current                  # nome do perfil ativo
vpn profile rm <nome> [-f]           # apaga um perfil (-f = sem confirmação)
vpn profile migrate                  # converte o config único legado no perfil "default"
```

- O perfil tem **todas** as chaves de `config.example` (básicas e avançadas). Um
  perfil novo é criado com os valores por omissão; edite-o para pôr os seus.
- **Assistente interativo** (`-i`): em vez de passar `CHAVE=valor` ou editar o
  ficheiro à mão, `vpn profile create -i <nome>` pergunta **cada** opção (básica e
  avançada), uma a uma, com o valor por omissão pré-preenchido — **Enter** aceita
  o padrão (já validado no #14). Cada resposta é **validada na hora** com as mesmas
  regras do `up`/`profile edit`; um valor inválido é reperguntado sem abortar o
  fluxo. No fim mostra um **resumo** e pede **confirmação** antes de gravar. Os
  **segredos nunca são pedidos** no assistente: só se guardam as referências ao
  Keychain (serviço/conta); se optar por criar a entrada na hora, é o próprio
  `security` que pede o segredo, sem eco nem registo. Exemplo:
  ```text
  $ vpn profile create -i trabalho
  Assistente de criacao do perfil 'trabalho' (Enter aceita o valor por omissao).
  Os segredos (PSK/password) nunca sao pedidos aqui: ficam no Keychain.

  -- Basico --
    Descricao do perfil (FORTICLIENT_DESCRIPTION) [vazio]: VPN do trabalho
    Nome da ligacao (VPN name) (FORTICLIENT_VPNNAME) [vazio]: trabalho-vpn
    Gateway principal (host ou host:porta) (FORTICLIENT_SERVER) [vazio]: gw.exemplo.com
    ...
    Grupo(s) DH (um ou lista 1-32) (FORTICLIENT_P1_DHGROUP) [20]:
    ...
  == Resumo do perfil 'trabalho' (backend forticlient) ==
  BACKEND=forticlient
  FORTICLIENT_SERVER=gw.exemplo.com
  FORTICLIENT_USER=<REDIGIDO>
  ...
  Gravar este perfil? [s/N]: s
  ```
  (`vpn profile edit -i` — reeditar um perfil existente pré-preenchido — ficou
  **fora** deste ticket; ver a nota no fim desta secção.)
- O **primeiro** perfil criado fica logo ativo. `create --use` força outro a ativo.
- **Segredos** (PSK, password) nunca vão no perfil: ficam no Keychain, isolados
  por perfil. Desde a 0.16.1 a conta do Keychain por omissão é o **nome do
  perfil** (único por construção), por isso dois perfis **nunca** partilham
  segredo sem o pedir — mesmo com o mesmo `FORTICLIENT_VPNNAME`. Para partilhar de
  propósito, ponha o mesmo `FORTICLIENT_PSK_ACCOUNT`/`FORTICLIENT_PASS_ACCOUNT` nos
  perfis (ver [PSK no Keychain](#psk-no-keychain-0120)). Uma chave com aspeto de
  segredo num perfil é recusada.
- **Migração (segredos gravados antes da 0.16.1):** se o segredo foi guardado sob
  a conta antiga (`FORTICLIENT_VPNNAME`), o `up` ainda o lê — recorre à conta
  antiga e **avisa** uma vez. Para deixar de ver o aviso, migre o item para a nova
  conta (o nome do perfil) ou fixe a antiga:
  ```sh
  # regravar sob a conta nova (nome do perfil); apague depois o item antigo
  security add-generic-password -s vpn-cli-forticlient-psk -a <perfil> -w
  # …ou manter a conta antiga, pondo no perfil:
  vpn profile edit <perfil> FORTICLIENT_PSK_ACCOUNT=<VPNNAME> FORTICLIENT_PASS_ACCOUNT=<VPNNAME>
  ```
- Pôr uma chave por comando: `vpn profile edit trabalho FORTICLIENT_SERVER=gw.exemplo.com`.
- **`vpn profile edit -i` (adiado):** o modo interativo da **edição** de um perfil
  existente (mesmo assistente, mas pré-preenchido com os valores atuais) **não**
  entra na 0.19.0. Reaproveita a maquinaria do `create -i`, mas acrescenta
  superfície própria — pré-popular a partir do ficheiro, preservar o estado de
  segredos já referenciados, lidar com o perfil ativo e com edições parciais — que
  merece o seu próprio ticket e revisão de QA. Até lá, edite um perfil com
  `vpn profile edit <nome> CHAVE=valor ...` ou `vpn profile edit <nome>` (abre o
  `$EDITOR`), ou recrie-o com `create -i`.

### O que `up` verifica

1. Recusa ligar se o FortiClient já tiver um túnel ativo (código 7).
2. Espera por `Connected` até `CONNECT_TIMEOUT` segundos. Falha logo (código
   1) se a tentativa voltar a `Disconnected`, ou se não começar a ligar em 10 s.
3. **Rota (opcional):** só se `CHECK_ROUTE` estiver definido; vazio por omissão
   (0.14.6). `route -n get <ROUTE_PROBE_IP>` tem de sair pela interface do túnel
   do backend (`utun*`/`ipsec*`); senão, código 6. `ROUTE_PROBE_IP`
   por omissão é o primeiro endereço da rede de `CHECK_ROUTE` (em `/31` e `/32`, o
   próprio endereço). Se `CHECK_ROUTE` for a faixa da rede local, o teste não diz
   nada sobre a VPN: o `up` avisa e não falha.
4. **DNS:** se `DNS_TEST_NAME` estiver definido (um nome que só resolve dentro
   da VPN), resolve-o com `dscacheutil`, com timeout `DNS_TIMEOUT`. Se falhar,
   código 6.

Sem verificações configuradas, uma ligação boa sai com 0. O código 6 **nunca
desliga** o túnel. Para uma verificação útil, escolha algo que só exista do lado
da VPN:

```sh
vpn up      # mostra "tunel: utunN <endereço>; N rotas por ele: ..."
# depois, no config (exemplos):
#   CHECK_ROUTE=10.20.0.0/16        uma rede corporativa
#   CHECK_ROUTE=10.20.0.15/32       ou um servidor
#   DNS_TEST_NAME=intranet.example  ou um nome que só resolve lá dentro
```

### O túnel do FortiClient precisa de um processo em segundo plano

O `fctctld` desliga o túnel cerca de 2 segundos depois de o cliente fechar a
ligação de controlo (visto ao vivo com a 0.14.5). Por isso, desde a 0.14.6, o `up`
deixa um processo `fct-msg hold` só a mantê-la aberta:

- não tem segredos, nem argumentos, nem ambiente, e não escreve nada;
- continua depois de fechar o terminal, mas **não** depois de terminar a sessão
  do utilizador ou reiniciar o Mac: aí o túnel cai;
- o `vpn down` desliga e termina-o. Se o matar à mão, o túnel cai;
- o `vpn status` mostra o número dele na linha `controlo:`.
- há um só por ligação. Se correr dois `vpn up` ao mesmo tempo, o segundo sai
  logo com o código 7 (0.14.7).

Para procurar o processo à mão, use `ps -axo pid,command | awk '$2=="fct-msg" && $3=="hold"'`.
Um `ps | grep 'fct-msg hold'` ou um `pgrep -f` também pode apanhar o próprio comando
da procura, que parece um segundo processo e desaparece logo.

### Deteção do FortiClient (só leitura)

`status` e `up` consideram o túnel do FortiClient ativo se houver: o processo
`…/Fortinet/FortiClient/bin/iked`, uma interface `utun` com IP `10.0.x.x`, ou
o serviço `com.fortinet.*` em `Connected` em `scutil --nc list`. Nada disto
altera o FortiClient. Com o backend `forticlient`, o estado do backend usa o
critério mais estrito da secção dele (só a faixa `FORTICLIENT_TUNNEL_NET`).

## Códigos de saída

| Código | Significado |
|-------:|-------------|
| 0  | Sucesso (`up`: ligado e verificado; `down`: desligado; `status`: ligado) |
| 1  | Erro do backend: pedido recusado, ou a tentativa morreu / não arrancou; `forticlient`: pacote recusado pela guarda de tamanho, envio falhado, resposta inválida ou de recusa |
| 2  | Uso inválido (comando, opção ou argumento a mais) |
| 3  | Configuração em falta ou inválida (backend desconhecido ou incompleto, chave com aspeto de segredo, permissões abertas, serviço do FortiClient); `forticlient` real: o `fctctld` pediu credenciais (`-15`) |
| 4  | `status`: desligado |
| 5  | Timeout à espera de `Connected`/`Disconnected` |
| 6  | **Ligado, e o túnel fica de pé**, mas uma verificação que configurou (`CHECK_ROUTE` ou `DNS_TEST_NAME`) falhou. Para desligar: `vpn down` |
| 7  | Conflito: túnel do FortiClient ativo, ou outro `vpn up` a decorrer; `up` recusado |
| 8  | Backend indisponível: FortiClient não instalado, `swiftc` em falta ou a falhar, cache do auxiliar insegura; `forticlient` real: socket inexistente ou ninguém a escutar |
| 9  | Sem permissão ou não autorizado: `vpn fcprofile apply`; `forticlient` real: socket do caminho por omissão que não é do root, ou sem permissão para o abrir |
| 10 | `status`: a ligar ou a desligar |
| 11 | Modo simulado: a mensagem foi mostrada e nada foi enviado (`up`/`down` do backend `forticlient`) |

## Configuração

Ver `config.example`. Formato `CHAVE=valor` (espaços à volta do `=` são
aceites), lido linha a linha, **nunca executado**. Chaves desconhecidas são
erro; chaves com `PASS`, `SECRET`, `PSK`, `TOKEN`, `KEY`, `OTP` ou `COOKIE` no
nome (maiúsculas ou minúsculas) são recusadas. A única exceção são as quatro
chaves `FORTICLIENT_PSK_FROM_KEYCHAIN`, `_SERVICE`, `_ACCOUNT` e `_KEYCHAIN`
(0.12.0) e as quatro equivalentes `FORTICLIENT_PASS_*` (0.13.0): só dizem onde
estão a PSK e a password no Keychain, nunca o valor. As mensagens de erro só citam o
número da linha, nunca o conteúdo. O ficheiro (seguindo links) tem de ser seu
ou do root e não ter escrita para grupo/outros. Credenciais ficam no Keychain.

**Nota (§18.2):** o `fctctld` desiste sozinho se a Phase 1 não subir em 123 s
e limpa a ligação, aconteça o que acontecer ao nosso socket.

### Advanced Settings: protocolo IKE/IPsec (0.18.0, #14)

Até à 0.17.0 o CONNECT levava sempre os valores do único perfil validado ao vivo
(`example-vpn`). Desde a 0.18.0 cada perfil escolhe o seu protocolo, como no
"Advanced Settings" do FortiClient. **Os valores por omissão são exatamente os
desse perfil**: um perfil que não mexa nestas chaves monta um CONNECT
byte-a-byte igual ao da 0.17.0.

VPN Settings:
- `FORTICLIENT_IKE_VERSION` — `1` ou `2` (omissão `2`).
- `FORTICLIENT_IKE_MODE` — `main` ou `aggressive` (omissão `aggressive`).
- `FORTICLIENT_ADDR_MODE` — `mode-config` (o gateway atribui o endereço, omissão)
  ou `manual`. Com `manual`, `FORTICLIENT_ADDR_IP` (e opcionalmente
  `FORTICLIENT_ADDR_MASK`) definem o endereço; `mode_cfg_enabled` vai a 0.
  **O modo manual foi testado ao vivo (2026-12-16) e NÃO estabeleceu túnel**
  contra um gateway que exige mode-config: o SA_INIT e o SAML passaram, mas a
  ligação falhou no IKE_AUTH final (o `iked` negociou os selectors `0.0.0.0/0` de
  sempre). Use `mode-config` — o caminho provado — salvo contra um gateway
  configurado para endereçamento estático (docs/re-fctctld.md §37.5).

Phase 1 (IKE SA):
- `FORTICLIENT_P1_PROPOSALS` — lista `ENC|AUTH` separada por vírgula, ex.:
  `AES128|SHA1,AES256|SHA256`.
- `FORTICLIENT_P1_DHGROUP` — um grupo DH (1–32) ou uma lista por espaço/vírgula,
  ex.: `20` ou `20 14 5`. O primeiro grupo vai no inteiro `dh_group`; a lista
  inteira vai na string `dh_groups_new`, que é o que o `iked` lê (§20.4a; o
  separador de uma lista com mais de um grupo ainda não foi validado ao vivo).
  Validado ao vivo (2026-12-16): o cliente transmite exatamente o grupo do perfil
  e o gateway impõe o seu — DH 14 foi recusado, DH 20 aceite (docs §37.5).
- `FORTICLIENT_P1_LIFETIME` — Key Life da fase 1, em segundos (120–604800).
- `FORTICLIENT_P1_LOCALID` — Local ID (opcional). Vazio = sem linha `srcid`; com
  valor, o `iked` emite `srcid "<valor>"` (§20.4a — leitor confirmado).
- `FORTICLIENT_P1_DPD`, `FORTICLIENT_P1_NATT` — Dead Peer Detection e NAT
  Traversal (`yes`/`no`).

Phase 2 (IPsec SA):
- `FORTICLIENT_P2_PROPOSALS`, `FORTICLIENT_P2_DHGROUP` — como na fase 1 (DH é um
  só grupo).
- `FORTICLIENT_P2_LIFETIME_SEC` (segundos) e `FORTICLIENT_P2_LIFETIME_KB`
  (KBytes; `0` = desligado).
- `FORTICLIENT_P2_PFS` — Perfect Forward Secrecy (`yes`/`no`).

Gateways e metadados:
- `FORTICLIENT_SERVERS` — gateways redundantes (`host[:porta]`, separados por
  espaço/vírgula). O `up` **tenta-os por ordem** (failover), a seguir ao
  `FORTICLIENT_SERVER` principal: cada gateway recebe uma tentativa completa
  (CONNECT + espera do túnel) e o primeiro que ligar vence; se um falha, o `up`
  cancela e passa ao próximo. A struct do CONNECT só tem um campo `server`, por
  isso a redundância é o CLI a percorrer a lista, enviando um CONNECT por gateway.
  (O failover contra um **segundo gateway real** ainda não foi validado ao vivo —
  faz parte da ronda de validação do #14; com SAML, o login é feito contra o
  gateway principal.)
- `FORTICLIENT_DESCRIPTION` — descrição livre do perfil (uma linha, até 200
  caracteres). Metadado local, mostrado em `vpn profile list`; não entra no
  CONNECT.

O modo simulado (`vpn up`, código 11) mostra o protocolo escolhido (linhas
`ike:`, `phase1:`, `phase2:`, e `gateways:` quando há mais do que um).

### PSK no Keychain (0.12.0)

Com o grupo DH 20 (0.11.0), o gateway passou a responder ao IKE_SA_INIT. A
negociação parou depois na IKE_AUTH com "no pre-shared key found". O perfil
autentica a SA IKE com PSK (`AuthMethod=0`, §12.1), e o `fctctld` só escreve
a linha `psk` no `iked.conf` se o campo `preshared_key` (pacote 0x160,
`char[81]`, até 80 bytes) vier preenchido (§22).

A PSK **nunca** vai para o config, o repositório, o argv, o log ou o ecrã.

**Onde fica:** um item *generic password* do Keychain do macOS.
- Serviço: `FORTICLIENT_PSK_SERVICE`, por omissão `vpn-cli-forticlient-psk`.
- Conta: `FORTICLIENT_PSK_ACCOUNT`; vazia, usa por omissão o **nome do perfil**
  (0.16.1) — isola os perfis entre si. Num config único legado (ou com
  `VPN_CLI_CONFIG`), sem perfil, usa o `FORTICLIENT_VPNNAME`, como antes.

**Como é usada:**
- Está ligado por omissão (`FORTICLIENT_PSK_FROM_KEYCHAIN=yes`): o perfil usa PSK (`auth_method=0`). Com `no` o CONNECT vai sem PSK, com aviso.
- Só no **modo real** e só no `up`: o `down` não a lê. No dry-run o Keychain não é lido e o campo vai vazio.
- O `vpn` corre `/usr/bin/security find-generic-password -s <serviço> -a <conta> -w`. O valor sai do stdout para uma variável e daí, por stdin, para o auxiliar (D2).
- A lista de campos e o pacote são descartados logo depois do envio. É o mais que o zsh permite: não há forma de apagar a memória em garantia.
- O `parse` do auxiliar mostra o campo como `<REDIGIDO>`.
- Se o servidor ecoar a PSK numa resposta (razão de `p1down`/`racoon_error`, texto de erro), ela é trocada por `<REDIGIDO>` no ecrã e no log, sem distinguir maiúsculas (0.12.1, §24.1).

**Se falhar, nada é enviado** (um CONNECT sem PSK já se sabe que falha):

| Situação | Código |
|---|---|
| Item inexistente (o `security` sai com 44) | 3, com o comando para o gravar |
| Keychain de `FORTICLIENT_PSK_KEYCHAIN` inexistente | 3 |
| PSK vazia, com mais de 80 bytes ou com caracteres de controlo | 3 |
| Acesso negado, diálogo cancelado ou Keychain trancado (outro código) | 9 |

Com `FORTICLIENT_PSK_FROM_KEYCHAIN=no`, o modo real avisa que o CONNECT vai sem
PSK.

**Diálogo do macOS:** o item criado pelo próprio `security` (comando abaixo)
já confia no `/usr/bin/security`, por isso a leitura não deve pedir nada. Se o
item tiver sido criado de outra forma (Acesso a Porta-chaves), a 1.ª leitura
abre um diálogo "security quer usar a informação confidencial…". Responda
"Permitir sempre" ou "Permitir". Se cancelar, o `up` sai com 9 sem enviar.

**Item já gravado** (o chief gravou a PSK do CEO no Keychain do login): serviço
`vpn-cli-forticlient-psk`, conta `example-vpn`, que são os nomes por
omissão. Para esta máquina basta o passo 5.

**Comandos para o CEO** (no Terminal, sem `sudo`):

```sh
# 1. Gravar: o -w no FIM, sem valor, faz o security PEDIR a PSK duas vezes, sem
#    eco. O valor não fica no argv nem no histórico. Nunca escreva a PSK na linha
#    de comandos.
security add-generic-password -s vpn-cli-forticlient-psk -a example-vpn -l "vpn-cli PSK example-vpn" -w

# 2. Confirmar que o item existe. Mostra só os atributos, SEM a PSK (não use -w
#    nem -g aqui).
security find-generic-password -s vpn-cli-forticlient-psk -a example-vpn >/dev/null && echo "PSK presente"

# 3. Substituir (PSK mudou): -U atualiza o item existente e volta a pedir a PSK.
security add-generic-password -U -s vpn-cli-forticlient-psk -a example-vpn -l "vpn-cli PSK example-vpn" -w

# 4. Apagar.
security delete-generic-password -s vpn-cli-forticlient-psk -a example-vpn

# 5. No config (~/.config/vpn-cli/config):
#      FORTICLIENT_MODE=real
#    (FORTICLIENT_PSK_FROM_KEYCHAIN=yes e o serviço vpn-cli-forticlient-psk já
#    são a omissão.) Ligar (a negociação + SAML pode levar mais de 2 min):
vpn up -t 150
```

### Password do utilizador no Keychain (0.13.0)

Com a PSK, a negociação passou a IKE_AUTH. Na autenticação do utilizador, o log
do `iked` mostrou que o perfil usa **EAP-MSCHAPv2** (utilizador + password), não
SAML. Falhou com o erro 691, porque a opção A enviava o marcador `x` como
password.

A password real vem agora do Keychain, pelo mesmo caminho da PSK:
- Item *generic password* com serviço `FORTICLIENT_PASS_SERVICE`, por omissão `vpn-cli-forticlient-password`.
- Conta `FORTICLIENT_PASS_ACCOUNT`; vazia, usa por omissão o **nome do perfil**
  (0.16.1; no config legado/exato, o `FORTICLIENT_VPNNAME`).
- Está ligado por omissão (`FORTICLIENT_PASS_FROM_KEYCHAIN=yes`), mas só com `FORTICLIENT_XAUTH=yes`; na opção B não há credenciais.
- Só no modo real e só no `up`. Vai por stdin ao auxiliar para o campo `password` (pacote 0xd5, `char[129]`, até 128 bytes), no lugar do marcador.
- Os dois segredos (PSK e password) são lidos **antes** de montar o pacote. Se qualquer um falhar, nada é enviado, com os mesmos códigos da PSK (3 ou 9).
- A password entra na mesma redação da PSK (`<REDIGIDO>` no ecrã e no log, sem distinguir maiúsculas, também com metacaracteres).
- Com `FORTICLIENT_PASS_FROM_KEYCHAIN=no`, vai o marcador e o modo real avisa (erro 691 esperado).

```sh
# Gravar (o -w no FIM pede a password duas vezes, sem eco; nunca na linha de comandos)
security add-generic-password -s vpn-cli-forticlient-password -a example-vpn -l "vpn-cli password example-vpn" -w
# Confirmar que existe (sem a mostrar)
security find-generic-password -s vpn-cli-forticlient-password -a example-vpn >/dev/null && echo "password presente"
# Substituir (-U) ou apagar
security add-generic-password -U -s vpn-cli-forticlient-password -a example-vpn -l "vpn-cli password example-vpn" -w
security delete-generic-password -s vpn-cli-forticlient-password -a example-vpn
# Ligar (FORTICLIENT_MODE=real no config; o resto é a omissão)
vpn up -t 150
```

### SSO/SAML pelo browser do sistema (0.14.0)

Se o login do utilizador for SSO (Entra), o `vpn` faz o mesmo que o FortiClient
com o browser externo (re-fctctld.md §26 a §28). Liga-se com
`FORTICLIENT_AUTH=saml`; a omissão é `password`, que é o caminho da secção
anterior. No `up` em modo real:

1. Escuta em `127.0.0.1`, só no loopback. Por omissão
   (`FORTICLIENT_SAML_REDIRECT_PORT=0`), numa porta livre, como o FortiClient.
2. Faz `POST https://<FORTICLIENT_SERVER>:FORTICLIENT_SAML_PORT/saml_login?`
   (porta 4433) com `REDIRECT_PORT=<porta>`. O gateway responde com o URL do
   login (`/saml?<id>`).
3. Abre esse URL no browser do sistema, mas só se for do mesmo gateway. Desde a
   0.15.0 abre-o **em segundo plano** (`open -g`). Se a sessão do Entra ainda for
   válida, o login conclui-se sozinho e a janela não vem para a frente. Se não
   acabar em 5 segundos, o `vpn` avisa no terminal (mesmo com `-q`) e traz o
   browser para a frente, para fazer o login. Com `FORTICLIENT_SAML_BACKGROUND=no`,
   abre logo à frente, como antes.
4. O gateway redireciona o browser para o listener com o `tokenid` e o `username`
   na própria query (`/?tokenid=<hex>&username=<email>`, o formato visto na
   tentativa real do CEO, 0.14.2). O `vpn` usa-os diretamente. Se, em vez disso,
   vier um `?id=`, o `vpn` pede `/remote/saml/auth_id?id=<id>` ao gateway e tira
   do HTML o `tokenid` e o `username`.
5. O `tokenid` vai no campo `password` (0xd5). O `user` (0x94) leva o mesmo `UID`
   que foi no POST do passo 2, o `fctUID` da máquina (0.14.5, §35): é ele que liga
   o login no browser ao EAP. O username do SSO não vai no pacote e fica só informativo.
   Tudo vai por stdin. O resto do CONNECT fica igual: PSK do Keychain, DH 20,
   opção A.

- Precisa de `FORTICLIENT_XAUTH=yes`. O `FORTICLIENT_USER` deixa de ser obrigatório e
  não é usado no SSO.
  A password do Keychain (`FORTICLIENT_PASS_*`) não é lida.
- O `id`, o `tokenid` e o username nunca vão para argv, log, ficheiros ou ecrã, e
  ficam `<REDIGIDO>` mesmo se o servidor os ecoar. O cookie do login fica no
  browser; o `vpn` usa uma sessão HTTP efémera, sem cookies nem cache.
- Se já estiver a usar o browser, o login aparece na mesma como um separador novo
  nessa janela. No fim, a página tenta fechar-se, mas o browser pode não deixar.
- O tempo à espera do login (até `FORTICLIENT_SAML_TIMEOUT`, omissão 180 s) não
  conta no `CONNECT_TIMEOUT`/`-t`.
- **TLS:** o gateway envia só o certificado folha, sem o intermédio (§26.6). O
  macOS costuma ir buscar o intermédio sozinho. Se mesmo assim não validar, o
  `up` sai com o código 8 e manda ver `FORTICLIENT_SAML_CA_FILE`: um PEM com o
  intermédio público da GlobalSign, que se junta às CAs do sistema. A validação
  nunca é desligada.
- O POST leva sempre o campo `UID`: sem ele o gateway fecha a ligação (0.14.1). O
  valor é o `fctUID`, calculado como no FortiClient, só com leituras e sem root:
  1. `/etc/ems_id.conf`, se existir e se puder ler;
  2. senão, `conf/custome_machine_id.conf` na pasta do FortiClient;
  3. senão, o UUID de hardware do Mac, sem traços e em maiúsculas.

  Como no FortiClient, se a 1.ª linha do ficheiro tiver 8 bytes ou menos, usa-se o UUID
  de hardware. Se tiver mais e o conteúdo for inválido, o `up` sai com o código 3 antes do login.
  O `FORTICLIENT_FCTUID` (16 a 63 letras, dígitos e `. _ -`) substitui o cálculo. O
  valor segue por stdin e nunca aparece no argv, no log ou no ecrã.
- A chave `FORTICLIENT_SAML_UID` está obsoleta: é ignorada, com um aviso no `up`.
- Erros, todos **antes** de enviar o que quer que seja ao `fctctld`:

| Situação | Código |
|---|---|
| Sem redirect do browser dentro do `FORTICLIENT_SAML_TIMEOUT` | 5 |
| Com uma porta fixa, a porta já tem alguém a escutar (por ex. o FortiClient com o SSO aberto) | 7 |
| O gateway não responde, ou o TLS não valida (`FORTICLIENT_SAML_HTTP_TIMEOUT`, omissão 15 s) | 8 |
| Resposta inesperada do `saml_login` ou do `auth_id`; o browser não abre | 8 |
| O redirect não traz `tokenid` nem `id`; o `tokenid` tem mais de 128 bytes ou o username mais de 64 | 8 |

```sh
# No config: FORTICLIENT_MODE=real e FORTICLIENT_AUTH=saml (o resto é a omissão)
vpn up -t 150      # abre o browser; o -t conta só depois do login
```

A 1.ª tentativa real (0.14.1) confirmou o POST, a abertura do browser, o login
e o redirect para o listener, e mostrou o formato do redirect. Corrigido na
0.14.2. A 2.ª tentativa (0.14.2) chegou ao EAP, mas o `MSCHAPv2` recusou com o
erro 691: o `user` levava o email do SSO. A 3.ª (0.14.3), com o `user` vazio, nem
chegou ao EAP. A 0.14.5 põe no `user` o `fctUID` da máquina, como a GUI (§35),
e **ligou** na tentativa real seguinte (2026-12-15).

**0.11.0: grupo DH da fase 1 (§20.4a).** Na 2ª tentativa real, o `iked` negociou com o
MODP_1536 (grupo 5) em vez do grupo 20, e o gateway não respondeu. Causa: o
`fctctld` gera o `iked.conf` a partir da **string** em struct+0x477c, que é o
offset 0x4790 do pacote. No §20, os offsets contam a partir da struct; no §11 ao
§13, contam a partir do pacote, que tem mais 0x14 de cabeçalho à frente. Esse
campo é o `dh_groups_new` do §13.2, que deixávamos vazio, e vazio passa a `"5"`.
Desde a 0.11.0 o campo leva `20`. O `exg_mode` (`aggressive`, no 0x477c do pacote)
e o `dh_group` inteiro (no 0x478c) ficam como estavam. O layout, os tamanhos e as
guardas não mudam. Sem chaves novas no config.

**Migração para a 0.10.0:** sem chaves novas. No modo real, o `vpn up` passa a
ficar ligado ao `fctctld` até ao resultado da negociação ou até
`CONNECT_TIMEOUT` (`-t`). `CONNECT_TIMEOUT` passa a contar o `up` inteiro, e
`FORTICLIENT_REPLY_TIMEOUT` só a 1.ª resposta. Com SAML, use um `-t` que dê
tempo para autenticar (por ex. `vpn up -t 180`).

**Migração para a 0.7.0/0.8.0:** nova chave `FORTICLIENT_XAUTH` (`yes` por
omissão, opção A). Com `yes`, o `up` exige `FORTICLIENT_USER` (código 3 sem
ele); desde a 0.8.0 `status`, `down` e `config` continuam a funcionar com um
config sem utilizador. Para ligar, acrescente-o ou ponha `FORTICLIENT_XAUTH=no`.

**Migração para a 0.6.0:** `FORTICLIENT_ORI_SERVER` foi retirado (não existe
no CONNECT IKEv2). Um config antigo com essa chave é recusado com o código 3
("chave desconhecida"): apague a linha. A porta em `FORTICLIENT_SERVER` passa a
ser ignorada (pode tirá-la).

Variáveis de ambiente: `VPN_CLI_HOME` (raiz da configuração; por omissão
`~/.config/vpn-cli`, onde ficam `profiles/` e `active`), `VPN_CLI_CONFIG` (força um
ficheiro de configuração exato, ignorando os perfis), `VPN_CLI_LOG` (outro log),
`VPN_CLI_CACHE` (cache do auxiliar compilado) e `VPN_CLI_EDITOR` (editor do
`profile edit`, à frente de `$VISUAL`/`$EDITOR`). Só para testes: `VPN_CLI_SCUTIL`,
`VPN_CLI_FCT_SOCKET`, `VPN_CLI_FCT_HOME`, `VPN_CLI_REQUEST_ID`, `VPN_CLI_SAML_BASE`
(só `http://127.0.0.1:<porta>`, o mock do gateway) e `VPN_CLI_SAML_OPEN` (o
"browser" falso).

## Log

`~/Library/Logs/vpn-cli.log` (modo 600), uma linha por evento:
`2026-12-14T00:45:09Z [INFO] [up] ligado`. Abre no Console.app.

## Acrescentar um backend

Um backend é um conjunto de funções zsh em `bin/vpn`, na secção "Contrato dos
backends". Para um backend `<nome>`:

1. Acrescentar `<nome>` a `BACKENDS`.
2. Acrescentar as chaves próprias a `CFG`, com o prefixo `<NOME>_` (por ex.
   `GATEWAY_HOST`). Só as chaves em `CFG` são aceites no config; `vpn config`
   esconde as dos outros backends. Nunca chaves para segredos.
3. Implementar as operações:

| Função | Obrigatória | Contrato |
|---|:-:|---|
| `be_<nome>_validate` | sim | Valida as chaves próprias; erro com `die $EX_CONFIG` |
| `be_<nome>_preflight <up\|down\|status>` | sim | Confirma que o motor existe e pode ser usado; `die $EX_BACKEND` (8), `$EX_CONFIG` (3) ou `$EX_PERM` (9) |
| `be_<nome>_state` | sim | Imprime `Connected`, `Connecting`, `Disconnecting` ou `Disconnected`. Só leitura |
| `be_<nome>_start` | sim | Pede a ligação e regressa logo; o núcleo espera e faz o timeout |
| `be_<nome>_stop` | sim | Pede o desligamento e regressa logo |
| `be_<nome>_label` | sim | Descrição curta para mensagens |
| `be_<nome>_tunnel_iface` | sim | Padrão zsh das interfaces do túnel, usado na verificação de rota (ex. `'utun<->'`) |
| `be_<nome>_cancel` | não | Desfaz pedidos pendentes; chamada por `down` antes de ler o estado e por `up` quando a tentativa falha |
| `be_<nome>_status_json` | não | Campos extra para `status --json`, no formato `,"chave":valor` |
| `be_<nome>_status_text` | não | Linhas extra para `status` |
| `be_<nome>_dry_run` | não | Devolve 0 em modo simulado: `up`/`down` chamam `start`/`stop` uma vez (só mostram) e saem com 11 |
| `be_<nome>_cmd_<sub>` | não | Subcomando próprio: `vpn <sub> ...` (ex. `vpn fcprofile`) |
| `be_<nome>_owns_forticlient` | não | Devolve 0 se o backend controla o próprio túnel do FortiClient: `status` não avisa de "dois túneis" quando o túnel detetado é o dele |
| `be_<nome>_tunnel_detail` | não | Com `owns_forticlient`: descrição do túnel próprio (ex. `interface utun9 10.5.0.3`). Com o estado `Connected`, `status` dá o FortiClient como ativo e junta este detalhe |
| `be_<nome>_start_grace` | não | Segundos que `up` espera por um estado diferente de `Disconnected` antes de desistir (omissão 10); `0` = sem graça, só o timeout conta (o `forticlient` usa 0: com SAML o túnel só aparece depois de autenticar) |

O núcleo recusa (código 3) um backend a que falte uma operação obrigatória.
O núcleo já faz: leitura e validação do config, recusa com o FortiClient
ativo, espera com timeout e deteção de tentativas mortas, verificação de rota
e DNS, códigos de saída e log. Os testes têm um backend de exemplo ("demo")
que mostra o contrato a funcionar (`tests/run.zsh`, secção "ponto de extensão").

## Testes

```sh
tests/run.zsh
```

Correm sem rede, sem sudo e sem tocar em nenhuma VPN, e não dependem do estado
do Mac: `scutil`, `pgrep`, `ifconfig`, `route` e `dscacheutil` são
substituídos pelos de `tests/fakebin`. O backend `forticlient` é testado
contra um socket armadilha (`VPN_CLI_FCT_SOCKET`) que conta ligações, com um
controlo positivo: o resultado esperado é zero ligações. A primeira execução
compila o auxiliar Swift para `$TMPDIR/vpn-cli-test-cache`.

Cada reserva do qa tem testes próprios (secções `D1` a `D9`): binário plantado
na cache (sem manifesto, com manifesto forjado, adulterado, com escrita de
grupo), cache 777 ou por link, `swiftc` a falhar, argv do auxiliar gravado e
visto por `ps`, limites do `request_id`, utilizador ausente de todas as saídas
e do log, túnel de outro perfil, `P12PATH` com `..`, e modo real sem
FortiClient.

A 0.6.0 acrescenta:

- **Struct:** um parser independente em Python confirma cada campo no seu
  offset (`server` 0x14, `user` 0x94, `password` 0xd5, `preshared_key` 0x160,
  `vpnname` 0x71f0 e os inteiros), o tamanho de 0x72c0, o terminador NUL nas
  strings no limite e zero em todos os outros bytes. `ori_server` e `p12path`
  são recusados pelo auxiliar.
- **Guarda de tamanho:** uma cópia do script corta a saída do auxiliar (1238,
  29375, 29377, 0 bytes, comprimento declarado errado): tudo recusado com o
  código 1 e nada mostrado como pronto. Outra cópia, com o envio "autorizado" e
  sem a guarda do `fct_dispatch`, prova que a guarda de `fct_send_real` trava
  sozinha; um pacote completo chega ao envio, que não existe (código 9).
- **R1:** com uma cache "adulterada pelo próprio utilizador" (um Mach-O com
  manifesto coerente), o modo real recompila da fonte a cada envio e não toca
  na cache.
- **R2:** link a meio do caminho e modos 700, 100, 000, 640, 604, 500 e 200
  recusados; 600 e 400 aceites.
- **R3:** `SIGTERM` com um `swiftc` lento a meio: código 143, nada fica na
  cache e o `swiftc` é terminado; restos antigos apagados, recentes mantidos.
- **R4:** com `FORTICLIENT_TUNNEL_NET=10.5.0.0/24` e o túnel ativo, o texto e o
  JSON dizem que o FortiClient está ativo e que o túnel é deste backend.

A 0.7.0 acrescenta:

- **Valores (§12.1):** um verificador Python independente, com os offsets e
  valores copiados do documento, compara **todos** os bytes do CONNECT
  capturado (fora do `request_id`) nas opções A e B. O SAML, a porta e o
  browser vêm do config.
- **xauth:** A por omissão (`xauth_enabled=1`, user + marcador), B com
  `FORTICLIENT_XAUTH=no` (sem credenciais, aceite sem utilizador); A sem
  utilizador e valores inválidos dão 3.
- **DISCONNECT:** 148 bytes, cabeçalho 148/0/5, só o `server`, resto a zero. O
  auxiliar recusa `vpnname` no msgtype 5, msgtypes desconhecidos, e um parse
  curto ou de msgtype desconhecido.
- **Guardas:** DISCONNECT com 147, 20 ou 149 bytes, ou com o msgtype trocado,
  recusado com 1; a guarda de `fct_send_real` trava sozinha um DISCONNECT de
  147 bytes. As mensagens dizem "curto demais" só para pacotes curtos.

A 0.8.0 acrescenta:

- **Verificador reutilizável:** `tests/pktchk.py <pacote> A|B|disconnect`
  monta o pacote esperado a partir das tabelas do documento (§11.2, §12.1,
  §12.3, §13), sem usar o auxiliar Swift, e compara todos os bytes. Também
  confirma que os campos conhecidos não se sobrepõem. Numa diferença, diz o
  offset e o campo.
- **§13:** o `layout` do auxiliar tem de dar os offsets e tamanhos do §13
  (`proposals` 0x4990/0x200, 0x4b90–0x4bbc, fase 2), sem sobreposições e com
  os campos ocultos livres. No pacote, nada fica em `local_id` (o `dh_groups_new`
  leva `20` desde a 0.11.0) e a fase 2 vai preenchida. Um `key_life` no offset antigo é
  apanhado pelo verificador (dentro de `local_id`).
- **Utilizador só no `up`:** sem `FORTICLIENT_USER` e com a opção A, `up` dá 3
  (também no modo real, antes de enviar), e `status`, `down` e `config`
  funcionam.

A 0.9.0 acrescenta (envio real, **só contra um mock**; o socket de teste fica
sempre em `$T`, e a armadilha continua a provar 0 ligações):

- **Mock do `fctctld`:** aceita, lê cabeçalho + corpo, guarda os bytes e segue
  um cenário (resposta, fechar ou esperar, túnel a aparecer/desaparecer). Os
  bytes recebidos são conferidos pelo `tests/pktchk.py`: CONNECT A (com o
  utilizador real, `--user`), B e DISCONNECT.
- **Resposta:** sem resposta, timeout, código 0, `-15` (3), outro negativo (1),
  texto de erro (1, utilizador redigido no ecrã e fora do log), texto
  informativo, `-1` ao disconnect, cabeçalho/corpo truncados e comprimento
  inválido (1).
- **Guardas:** pacote curto, longo ou com o msgtype trocado é recusado pela
  guarda de `fct_send_real` (sem a do dispatch) e, sem nenhuma guarda da shell,
  pelo próprio `fct-msg send`, antes do `connect()`: o mock não recebe nada.
- **Socket:** inexistente ou ficheiro normal (8); no caminho por omissão, um
  socket que não é do root (9, nada enviado; testado numa cópia com o caminho
  por omissão redirecionado para o mock).
- **D2/D4:** `ps` durante o envio e o argv gravado não têm o utilizador nem
  campos; o log não tem o utilizador nem o SHA-256 do pacote real.
- **R1:** o modo real recompila da fonte a cada envio e envia o pacote certo.

A 0.10.0 acrescenta (respostas assíncronas, §16, **só contra o mock**). O mock
passa a aceitar várias respostas no mesmo socket (`reply=hex1,hex2`,
`gap=`), com mensagens de 5148 B como as do `ipsec_control`:

- **1 → 4:** código 1, uma só ligação. O log mostra
  `respostas=2 eventos=6:1,6:4`. A razão aparece com o utilizador tapado
  (também em maiúsculas e só a parte local) no ecrã e no log, e um marcador
  posto mais adiante no corpo nunca sai.
- **1 → 8:** com túnel dá 0 (só para no eof), sem túnel dá 5. Com o servidor
  a segurar a ligação, o auxiliar mantém o socket aberto até ao prazo.
- **1 → nada:** dá 5. Para no prazo, e o `up` não espera duas vezes o
  timeout.
- **1 → eof com túnel:** dá 0.
- **Outros eventos:** 1 → 6 dá 1, com a razão limitada a 512 caracteres;
  1 → 3 dá 1, com o detalhe `-105`; um 4 logo na 1.ª mensagem dá 1.
- **Auxiliar direto:** `--listen 0` lê só a 1.ª mensagem e `--listen 5` lê as
  duas; `--listen` inválido é recusado; para nas 64 mensagens; uma 2.ª
  mensagem truncada dá 1; o JSON nunca tem o corpo cru.

## Voltar a usar só o FortiClient

1. `vpn down` (desliga o túnel deste comando).
2. Ligar a VPN no FortiClient como antes. O FortiClient nunca foi alterado.
3. Para remover o vpn-cli:
   ```sh
   rm ~/.local/bin/vpn
   rm -rf ~/.config/vpn-cli ~/Library/Logs/vpn-cli.log
   ```

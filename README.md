# FortiClient CLI by Solutio

`fctvpn` — CLI para **macOS** que liga, desliga e consulta uma VPN **FortiClient** por
comando — com vários perfis, isolamento de segredos no Keychain e um assistente
interativo para criar perfis. Pensado para automação: um comando para cada ação,
códigos de saída claros, saída opcional em JSON.

> O `fctvpn` controla um perfil que já existe no FortiClient, falando com o serviço
> de controlo local dele. Não substitui o FortiClient nem fala diretamente com o
> gateway; orquestra a ligação e verifica-a.

> O pacote (repo e fórmula Homebrew) chama-se `forticlient-vpn-cli`; o comando
> instalado chama-se `fctvpn`.

> **Mudança incompatível na 0.20.0:** o comando passou a chamar-se `fctvpn`
> (antes `vpn`). Quem instalou a `0.19.0` deve correr `brew upgrade
> forticlient-vpn-cli` e passar a invocar `fctvpn`; o antigo `vpn` deixa de ser
> instalado. Se tinha scripts ou aliases a chamar `vpn`, atualize-os (ou crie um
> alias seu: `alias vpn=fctvpn`).

## Requisitos

- macOS com `zsh` (o interpretador por omissão).
- **Command Line Tools do Xcode** (`swiftc`): o `fctvpn` compila um pequeno auxiliar
  Swift no primeiro uso. Instale com `xcode-select --install` se faltar.
- O FortiClient instalado, com o perfil de VPN a controlar.

## Instalação

### Homebrew (recomendado)

```sh
brew tap solutio-me/forticlient-vpn-cli
brew trust solutio-me/forticlient-vpn-cli   # Homebrew pede confiança explícita em taps de terceiros
brew install forticlient-vpn-cli
```

(`brew trust` é pedido uma vez por tap, a partir do Homebrew 7.)

### Manual

```sh
git clone https://github.com/solutio-me/forticlient-vpn-cli.git
ln -s "$PWD/forticlient-vpn-cli/bin/fctvpn" /usr/local/bin/fctvpn   # ou outro diretório no seu PATH
```

O `bin/fctvpn` localiza o auxiliar em `libexec/fct-msg.swift` relativo a si próprio;
mantenha a estrutura `bin/` + `libexec/`.

## Começar

```sh
fctvpn profile create -i trabalho   # assistente: pergunta cada opção do perfil
fctvpn up                           # liga o perfil ativo e espera por "Connected"
fctvpn status                       # estado atual (+ deteção do túnel)
fctvpn down                         # desliga
```

Por omissão um perfil é criado em **modo simulado** (`FORTICLIENT_MODE=dry-run`):
os comandos mostram o que fariam e saem com o código 11, sem enviar nada. Ponha
`FORTICLIENT_MODE=real` quando quiser que o `up`/`down` atuem de verdade.

## Comandos

```
fctvpn up     [-p NOME] [-t|--timeout SEG] [-q]   liga e espera por "Connected"; verifica rota e DNS
fctvpn down   [-p NOME] [-t|--timeout SEG] [-q]   desliga e espera por "Disconnected"
fctvpn status [-p NOME] [--json] [-q]             estado do backend + deteção do túnel
fctvpn config [-p NOME]                           valida e mostra a configuração efetiva
fctvpn version
fctvpn help | -h | --help
```

`-p NOME` escolhe o perfil só para aquele comando; sem `-p` usa-se o perfil ativo.

## Perfis

Cada ligação é um **perfil** nomeado em `~/.config/vpn-cli/profiles/<nome>` (modo
600). `up`, `down`, `status` e `config` operam sobre o **perfil ativo** ou sobre
o indicado com `-p`.

```sh
fctvpn profile list                     # lista os perfis (* marca o ativo)
fctvpn profile create <nome> [-i] [--use] [CHAVE=valor ...]
fctvpn profile edit <nome> [CHAVE=valor ...]   # sem chaves abre o $EDITOR
fctvpn profile use <nome>               # define o perfil ativo
fctvpn profile show [<nome>]            # configuração efetiva (o utilizador aparece redigido)
fctvpn profile current                  # nome do perfil ativo
fctvpn profile rm <nome> [-f]           # apaga um perfil
fctvpn profile migrate                  # converte um ~/.config/vpn-cli/config legado no perfil "default"
```

- O primeiro perfil criado fica logo ativo; `create --use` força outro a ativo.
- Um perfil tem **todas** as chaves de [`config.example`](config.example), com os
  valores por omissão; edite-o para pôr os seus.

### Assistente interativo (`-i`)

`fctvpn profile create -i <nome>` pergunta **cada** opção do perfil, uma a uma, com
o valor por omissão pré-preenchido (**Enter** aceita). Cada resposta é validada
na hora; um valor inválido é reperguntado. No fim mostra um resumo e pede
confirmação antes de gravar. Os **segredos nunca são pedidos** no assistente: só
se guardam referências ao Keychain (serviço/conta) — se optar por criar a entrada
na hora, é o próprio `security` que pede o segredo, sem eco nem registo.

```text
$ fctvpn profile create -i trabalho
Assistente de criacao do perfil 'trabalho' (Enter aceita o valor por omissao).
...
  Nome da ligacao (VPN name) (FORTICLIENT_VPNNAME) [vazio]: trabalho-vpn
  Gateway principal (host ou host:porta) (FORTICLIENT_SERVER) [vazio]: vpn.example.com
  ...
Gravar este perfil? [s/N]: s
```

## Configuração

As chaves estão todas documentadas em [`config.example`](config.example): servidor
e gateways redundantes, autenticação (password ou SSO/SAML), XAuth, tempos, e os
parâmetros do "Advanced Settings" do FortiClient (IKE version, modo, endereçamento,
Phase 1/2 — propostas, grupos DH, key life, PFS, DPD, NAT-T).

`fctvpn config` valida o perfil e mostra a configuração efetiva (o nome de utilizador
aparece sempre redigido).

### Segredos no Keychain

A **PSK** e a **password** do utilizador **nunca** vão no ficheiro do perfil:
ficam no Keychain do macOS e só são lidas no modo real, no momento do `up`. Por
omissão a conta do item é o **nome do perfil** (isola perfis entre si). Para as
gravar:

```sh
security add-generic-password -s vpn-cli-forticlient-psk      -a <perfil> -w
security add-generic-password -s vpn-cli-forticlient-password -a <perfil> -w
```

(O `security` pede o valor sem o mostrar.) Uma chave com aspeto de segredo
(`PSK`, `PASSWORD`, `TOKEN`, …) num perfil é recusada.

### SSO / SAML

Com `FORTICLIENT_AUTH=saml`, o `fctvpn` faz o fluxo de SSO pelo browser do sistema
(escuta em `127.0.0.1`, abre o URL de login do gateway e recolhe o token). Exige
`FORTICLIENT_XAUTH=yes`. Veja as chaves `FORTICLIENT_SAML_*` em `config.example`.

## Códigos de saída

| Código | Significado |
|---|---|
| 0  | sucesso / ligado (status) |
| 1  | erro do backend |
| 2  | uso inválido |
| 3  | configuração em falta ou inválida |
| 4  | desligado (status) |
| 5  | timeout |
| 6  | ligado, mas uma verificação (rota/DNS) falhou |
| 7  | túnel do FortiClient ativo, ou outro `up` a decorrer |
| 8  | backend indisponível |
| 9  | sem permissão (envio real não autorizado) |
| 10 | a ligar / a desligar (status) |
| 11 | modo simulado: mostrado, nada enviado |

## Desenvolvimento

A suíte de testes é offline e não liga nenhuma VPN real:

```sh
zsh tests/run.zsh
```

## Licença

MIT — ver [LICENSE](LICENSE).

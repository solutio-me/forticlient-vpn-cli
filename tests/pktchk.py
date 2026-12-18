#!/usr/bin/env python3 -I
"""Verificador independente dos pacotes do backend forticlient (so leitura).

Uso:  python3 -I tests/pktchk.py <pacote.bin> A|B|disconnect [--server H] [--vpnname V] [--user U] [--psk-file F] [--password-file F]

  --server   host esperado no campo server (omissao: vpn.example.com)
  --vpnname  nome do perfil esperado (omissao: example-vpn)
  --user     utilizador esperado na opcao A (omissao: "<REDACTED>", o do modo
             simulado; no modo real e o FORTICLIENT_USER)

Compara TODOS os bytes do pacote com o esperado, montado aqui a partir das
tabelas de docs/re-fctctld.md (sec. 11.2, 12.1, 12.3 e 13), sem usar o
libexec/fct-msg.swift. Unica excecao: o request_id (offsets 12-19), que o
servidor nao le. Sai com 0 e imprime "ok" se bater; senao, 1 e os primeiros
offsets diferentes (com o nome do campo, quando se conhece).

Modos:
  A           CONNECT, opcao A do xauth: xauth_enabled=1, user (--user) e
              password marcador "x".
  B           CONNECT, opcao B: xauth_enabled=0, sem user nem password.
  disconnect  DISCONNECT: cabecalho (148, 0, 5) + server; 148 bytes.

Os valores do CONNECT sao os do perfil real example-vpn (sec. 12.1) e os
do config por omissao (SAML yes, porta 4433, browser externo no).
"""
import argparse
import struct
import sys

CONNECT_SIZE = 0x14 + 0x72AC  # 29376
DISCONNECT_SIZE = 0x14 + 128  # 148

# (nome, offset absoluto, tipo, valor). Tipo: ("s", tamanho) ou "u32".
# Fonte dos offsets: sec. 11.2 (server..vpnname), 12.1 (ike_settings ate
# dh_group) e 13.2/13.3 (a partir de dh_groups_new, corrigidos em 0.8.0).
PROFILE = [
    ("auth_method", 0x158, "u32", 0),
    ("cert_storage", 0x15C, "u32", 0),
    ("adv_settings_enabled", 0x4760, "u32", 1),
    ("ike_version", 0x4764, "u32", 2),
    ("ike_eap_method", 0x4768, "u32", 0),
    ("external_browser", 0x476C, "u32", 0),
    ("fido_auth", 0x4770, "u32", 0),
    ("sso_enabled", 0x4774, "u32", 1),
    ("ike_saml_port", 0x4778, "u32", 4433),
    ("exg_mode", 0x477C, ("s", 0x10), "aggressive"),
    ("dh_group", 0x478C, "u32", 20),
    ("dh_groups_new", 0x4790, ("s", 0x200), "20"),  # sec. 20.4a (0.11.0)
    ("proposals", 0x4990, ("s", 0x200), "AES128|SHA1,AES256|SHA256"),
    ("key_life", 0x4B90, "u32", 86400),
    ("dpd_enabled", 0x4B94, "u32", 1),
    ("natt_enabled", 0x4B98, "u32", 1),
    ("sase_mode_enabled", 0x4B9C, "u32", 0),
    ("transport_mode", 0x4BA0, "u32", 0),
    ("udp_port", 0x4BA4, "u32", 4500),
    ("tcp_port", 0x4BA8, "u32", 443),
    ("oculto_4bac", 0x4BAC, "u32", 0),
    ("xauth_enabled", 0x4BB0, "u32", None),  # depende do modo
    ("vip_enabled", 0x4BB4, "u32", 1),
    ("oculto_4bb8", 0x4BB8, "u32", 0),
    ("mode_cfg_enabled", 0x4BBC, "u32", 1),
    ("local_id", 0x4EAC, ("s", 0x100), ""),
    ("network_id", 0x4FAC, "u32", 0),
    ("p2_proposals", 0x4FB0, ("s", 0x200), "AES128|SHA1,AES256|SHA256"),
    ("p2_dh_group", 0x51B0, "u32", 20),
    ("p2_key_life_type", 0x51B4, ("s", 0x20), ""),
    ("p2_key_life", 0x51D4, "u32", 43200),
    ("p2_key_life_kbytes", 0x51D8, "u32", 5120),
    ("p2_replay_detection_enabled", 0x51DC, "u32", 0),
    ("p2_pfs_enabled", 0x51E0, "u32", 1),
]


def size_of(t):
    return 4 if t == "u32" else t[1]


def build_expected(mode, server, vpnname, user="<REDACTED>", psk="", password="x"):
    names = {}  # offset -> nome, para as mensagens de erro

    def mark(name, off, n):
        for i in range(off, off + n):
            names[i] = name

    if mode == "disconnect":
        exp = bytearray(DISCONNECT_SIZE)
        struct.pack_into("<III", exp, 0, DISCONNECT_SIZE, 0, 5)
        exp[0x14:0x14 + len(server)] = server.encode()
        mark("server", 0x14, 128)
        return exp, names

    exp = bytearray(CONNECT_SIZE)
    struct.pack_into("<III", exp, 0, CONNECT_SIZE, 0, 1)

    def put(name, off, t, v):
        if t == "u32":
            struct.pack_into("<I", exp, off, v)
        else:
            raw = v.encode()
            assert len(raw) <= t[1] - 1, name
            exp[off:off + len(raw)] = raw
        mark(name, off, size_of(t))

    put("server", 0x14, ("s", 128), server)
    put("vpnname", 0x71F0, ("s", 65), vpnname)
    put("preshared_key", 0x160, ("s", 81), psk)  # 0.12.0: PSK do Keychain (so no modo real)
    for name, off, t, v in PROFILE:
        if name == "xauth_enabled":
            v = 1 if mode == "A" else 0
        put(name, off, t, v)
    if mode == "A":
        put("user", 0x94, ("s", 65), user)
        put("password", 0xD5, ("s", 129), password)  # 0.13.0: do Keychain no modo real
    else:
        put("user", 0x94, ("s", 65), "")
        put("password", 0xD5, ("s", 129), "")
    return exp, names


def check_layout():
    """Os campos conhecidos nao se sobrepoem e cabem na struct."""
    spans = [("server", 0x14, 128), ("user", 0x94, 65), ("password", 0xD5, 129),
             ("preshared_key", 0x160, 81), ("vpnname", 0x71F0, 65)]
    spans += [(n, o, size_of(t)) for n, o, t, _ in PROFILE]
    spans.sort(key=lambda x: x[1])
    for (a, oa, na), (b, ob, _) in zip(spans, spans[1:]):
        assert oa + na <= ob, "sobreposicao: %s (0x%x+0x%x) e %s (0x%x)" % (a, oa, na, b, ob)
    last = spans[-1]
    assert last[1] + last[2] <= CONNECT_SIZE, "campo fora da struct: " + last[0]


def main():
    ap = argparse.ArgumentParser(description="verificador de pacotes do backend forticlient")
    ap.add_argument("packet")
    ap.add_argument("mode", choices=["A", "B", "disconnect"])
    ap.add_argument("--server", default="vpn.example.com")
    ap.add_argument("--vpnname", default="example-vpn")
    ap.add_argument("--user", default="<REDACTED>")
    # A PSK esperada le-se de um ficheiro (nunca do argv, mesmo nos testes).
    ap.add_argument("--psk-file", default=None)
    ap.add_argument("--password-file", default=None)
    a = ap.parse_args()
    check_layout()
    d = open(a.packet, "rb").read()
    psk = open(a.psk_file).read().rstrip("\n") if a.psk_file else ""
    password = open(a.password_file).read().rstrip("\n") if a.password_file else "x"
    exp, names = build_expected(a.mode, a.server, a.vpnname, a.user, psk, password)
    if len(d) != len(exp):
        print("tamanho %d != %d" % (len(d), len(exp)))
        return 1
    exp[12:20] = d[12:20]  # request_id: o servidor nao o le
    diff = [i for i in range(len(d)) if d[i] != exp[i]]
    if diff:
        shown = ", ".join("0x%x (%s)" % (i, names.get(i, "fora dos campos")) for i in diff[:10])
        print("%d bytes diferentes: %s" % (len(diff), shown))
        return 1
    print("ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())

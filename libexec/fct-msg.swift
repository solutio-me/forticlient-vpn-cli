// fct-msg: monta e le mensagens do protocolo de controlo do FortiClient
// (/var/run/fctvpnctrl.sock). build/parse/layout sao so em memoria; SO o
// subcomando `send` abre um socket (AF_UNIX, o caminho dado em --socket), e SO o
// `saml` (0.14.0) escuta em 127.0.0.1 e fala HTTPS com o gateway (saml_login, auth_id).
//
// Formato (docs/re-fctctld.md, sec. 10, 11 e 12, RE estatica):
//   CONNECT    (msgtype 1): [cabecalho 20 B][struct C ipsec_conn_config, 0x72ac B] = 0x72c0
//   DISCONNECT (msgtype 5): [cabecalho 20 B][server, char[128]]                    = 0x94
// O corpo NAO e NSKeyedArchiver (sec. 11.1). O handle_ipsec_connect faz um memcpy
// de comprimento FIXO (0x72ac) a partir do byte 0x14, sem validar o tamanho
// recebido; o handler 5 le so o 'server' (0x14, 128 B; sec. 12.3). Um pacote mais
// curto do que o minimo de cada msgtype faria o fctctld (root) ler fora do
// buffer. Por isso o build produz SEMPRE o tamanho exato, zero-preenchido, e
// recusa-se a emitir outra coisa.
//
// Uso:
//   printf 'chave=valor\0...' | fct-msg build --msgtype N [--kind N] [--request-id N]  > mensagem
//   fct-msg parse < mensagem                                                          > JSON
//   fct-msg layout                                                                    > JSON do layout
//   fct-msg send --socket CAMINHO [--timeout S] [--listen S] [--hold FICHEIRO] < mensagem > JSON das respostas
//   fct-msg hold < socket ja ligado                        (so lancado pelo `send --hold`)
//   fct-msg saml --base https://H:P --port N --timeout S [--http-timeout S] [--front-after S] [--opener P] [--ca-file F] < UID > OK/tokenid/username
//
// Os campos (chave=valor) chegam SO por stdin, separados por NUL: nunca por
// argumentos, que qualquer processo do utilizador ve com `ps` (D2). Os
// argumentos so levam numeros (kind, msgtype, request_id) e, no `send`, o
// caminho do socket e o timeout. O pacote do `send` tambem chega por stdin.

import Foundation
import CoreServices   // browser por omissao (saml --front-after)

// ---------------------------------------------------------------------------
// Cabecalho de 20 bytes, little-endian (re-fctctld.md sec. 10.3 e 11.3):
//   offset 0  int32  comprimento TOTAL (cabecalho + corpo) = 0x72c0  confirmado
//   offset 4  int32  kind: 0 = canal ipsec_control                    confirmado
//   offset 8  int32  msgtype: 1 = connect, 5 = disconnect             confirmado
//   offset 12 uint64 request_id (correlacao). ESCRITO com o --request-id (nao
//                    e zero); o servidor NUNCA le os offsets 12 e 16 (sec. 10.5,
//                    11.5). Limitado a int64 (D3).
// ---------------------------------------------------------------------------
let HEADER_SIZE = 20
let HEADER_SLOTS = ["length", "kind", "msgtype", "request_id_lo", "request_id_hi"]
let HEADER_CONFIRMED = ["length", "kind", "msgtype"]
let STRUCT_SIZE = 0x72ac                    // sizeof(ipsec_conn_config), sec. 11.1
let PACKET_SIZE = HEADER_SIZE + STRUCT_SIZE // 0x72c0 = 29376: CONNECT
let DISCONNECT_SIZE = HEADER_SIZE + 128     // 0x94 = 148: cabecalho + server (sec. 12.3)
let MSGTYPE_CONNECT: UInt32 = 1
let MSGTYPE_DISCONNECT: UInt32 = 5
// Tamanho EXATO de cada pacote, por msgtype. Outro msgtype nao se monta.
let SIZE_BY_MSGTYPE: [UInt32: Int] = [MSGTYPE_CONNECT: PACKET_SIZE, MSGTYPE_DISCONNECT: DISCONNECT_SIZE]

// Campos da ipsec_conn_config que preenchemos. Offsets ABSOLUTOS, a contar do
// inicio do pacote. Tudo o resto fica a zero, como faz o _ipsec_init_conn_config
// (bzero(0x72ac)) antes de preencher. 'source' diz de onde vem o offset; o VALOR
// de cada campo vem do bin/fctvpn (perfil real, sec. 12.1).
enum FieldType { case cstr(Int), u32 }
struct FieldDef { let name: String; let offset: Int; let type: FieldType; let source: String }
let FIELDS: [FieldDef] = [
    FieldDef(name: "server",               offset: 0x014,  type: .cstr(128), source: "disasm: leaq 0x14(%rbx) + _resolv_addr (11.2); unico campo do DISCONNECT (12.3)"),
    FieldDef(name: "user",                 offset: 0x094,  type: .cstr(65),  source: "disasm: cmpb $0,0x94(%rbx) (11.2, 12.2)"),
    FieldDef(name: "password",             offset: 0x0d5,  type: .cstr(129), source: "disasm: cmpb $0,0xd5(%rbx) (11.2, 12.2)"),
    FieldDef(name: "auth_method",          offset: 0x158,  type: .u32,       source: "disasm: cmpl $1,0x158(%rbx) (11.2, 12.2)"),
    FieldDef(name: "cert_storage",         offset: 0x15c,  type: .u32,       source: "disasm: cmpl $1,0x15c(%rbx) (11.2, 12.2)"),
    FieldDef(name: "preshared_key",        offset: 0x160,  type: .cstr(81),  source: "schema do fcconfig (11.2, calculado)"),
    FieldDef(name: "adv_settings_enabled", offset: 0x4760, type: .u32,       source: "disasm: cmpl $0,0x4760(%rbx) (11.2, 12.2)"),
    FieldDef(name: "ike_version",          offset: 0x4764, type: .u32,       source: "disasm _ipsec_init_conn_adv_settings (12.1)"),
    FieldDef(name: "ike_eap_method",       offset: 0x4768, type: .u32,       source: "disasm _ipsec_init_conn_adv_settings (12.1)"),
    FieldDef(name: "external_browser",     offset: 0x476c, type: .u32,       source: "disasm _ipsec_init_conn_adv_settings (12.1)"),
    FieldDef(name: "fido_auth",            offset: 0x4770, type: .u32,       source: "disasm _ipsec_init_conn_adv_settings (12.1)"),
    FieldDef(name: "sso_enabled",          offset: 0x4774, type: .u32,       source: "disasm _ipsec_init_conn_adv_settings (12.1)"),
    FieldDef(name: "ike_saml_port",        offset: 0x4778, type: .u32,       source: "disasm _ipsec_init_conn_adv_settings (12.1)"),
    FieldDef(name: "exg_mode", offset: 0x477c, type: .cstr(16), source: "export do fcconfig (13.1): char[16] confirmado"),
    FieldDef(name: "dh_group", offset: 0x478c, type: .u32, source: "export do fcconfig, ancora -0x5938 (13.2)"),
    FieldDef(name: "dh_groups_new", offset: 0x4790, type: .cstr(0x200), source: "13.2; 20.4a: string do grupo DH da fase 1 lida pelo iked_conf_gen_config_file (struct+0x477c); vazia => \"5\""),
    FieldDef(name: "proposals", offset: 0x4990, type: .cstr(0x200), source: "export do fcconfig, ancora -0x5938 (13.2)"),
    FieldDef(name: "key_life", offset: 0x4b90, type: .u32, source: "export do fcconfig, ancora -0x5938 (13.2)"),
    FieldDef(name: "dpd_enabled", offset: 0x4b94, type: .u32, source: "export do fcconfig, ancora -0x5938 (13.2)"),
    FieldDef(name: "natt_enabled", offset: 0x4b98, type: .u32, source: "export do fcconfig, ancora -0x5938 (13.2)"),
    FieldDef(name: "sase_mode_enabled", offset: 0x4b9c, type: .u32, source: "export do fcconfig, ancora -0x5938 (13.2)"),
    FieldDef(name: "transport_mode", offset: 0x4ba0, type: .u32, source: "export do fcconfig, ancora -0x5938 (13.2)"),
    FieldDef(name: "udp_port", offset: 0x4ba4, type: .u32, source: "export do fcconfig, ancora -0x5938 (13.2)"),
    FieldDef(name: "tcp_port", offset: 0x4ba8, type: .u32, source: "export do fcconfig, ancora -0x5938 (13.2)"),
    // 0x4bac: campo oculto, nao exportado (13.2): fica a zero.
    FieldDef(name: "xauth_enabled", offset: 0x4bb0, type: .u32, source: "disasm: cmpl $0,0x4bb0(%rbx) (11.2, 12.2); ancora do 13"),
    FieldDef(name: "vip_enabled", offset: 0x4bb4, type: .u32, source: "export do fcconfig, ancora -0x5938 (13.2)"),
    // 0x4bb8: oculto, provavel vip_type (13.2): fica a zero.
    FieldDef(name: "mode_cfg_enabled", offset: 0x4bbc, type: .u32, source: "export do fcconfig, ancora -0x5938 (13.2)"),
    // remote_net_addr (0x4bcc, 13.3): enderecamento manual (ADDR_MODE=manual). OFFSET
    // documentado mas SEM leitor confirmado no daemon: so se escreve quando o perfil
    // pede modo manual; mode-config (default) nunca o toca. Pendente de validacao ao vivo (#14).
    FieldDef(name: "remote_net_addr", offset: 0x4bcc, type: .cstr(0x200), source: "13.3: enderecamento manual; offset documentado, leitor nao confirmado (pendente #14)"),
    // local_id (0x4eac, 13.3): Phase 1 Local ID. LEITOR CONFIRMADO (sec. 20.4a: a linha
    // `srcid "%s"` do iked.conf so sai se este campo != vazio). Default vazio => sem srcid.
    FieldDef(name: "local_id", offset: 0x4eac, type: .cstr(0x100), source: "13.3 + 20.4a: lido pelo iked_conf_gen_config_file (srcid); struct 0x4e98"),
    // ipsec_settings (fase 2), 13.3. dh_group, key_life e key_life_kbytes sao lidos pelo fctctld.
    FieldDef(name: "p2_proposals", offset: 0x4fb0, type: .cstr(0x200), source: "export do fcconfig, ancora -0x5938 (13.3)"),
    FieldDef(name: "p2_dh_group", offset: 0x51b0, type: .u32, source: "13.3; lido pelo fctctld (cmpl $0x12/$0x13)"),
    FieldDef(name: "p2_key_life", offset: 0x51d4, type: .u32, source: "13.3; lido pelo fctctld"),
    FieldDef(name: "p2_key_life_kbytes", offset: 0x51d8, type: .u32, source: "13.3; lido pelo fctctld"),
    FieldDef(name: "p2_replay_detection_enabled", offset: 0x51dc, type: .u32, source: "export do fcconfig, ancora -0x5938 (13.3)"),
    FieldDef(name: "p2_pfs_enabled", offset: 0x51e0, type: .u32, source: "export do fcconfig, ancora -0x5938 (13.3)"),
    FieldDef(name: "vpnname",              offset: 0x71f0, type: .cstr(65),  source: "disasm: leaq 0x71f0(%rbx) + schema do fcconfig (11.2)"),
]
let REQUIRED_BY_MSGTYPE: [UInt32: [String]] = [MSGTYPE_CONNECT: ["server", "vpnname"], MSGTYPE_DISCONNECT: ["server"]]

func fieldSize(_ f: FieldDef) -> Int {
    switch f.type { case .cstr(let n): return n; case .u32: return 4 }
}

func fail(_ msg: String, _ code: Int32 = 2) -> Never {
    FileHandle.standardError.write(("fct-msg: " + msg + "\n").data(using: .utf8)!)
    exit(code)
}

func putU32(_ v: UInt32, at off: Int, in d: inout [UInt8]) {
    for i in 0..<4 { d[off + i] = UInt8((v >> (8 * UInt32(i))) & 0xff) }
}

func getU32(_ d: [UInt8], _ off: Int) -> UInt32 {
    var v: UInt32 = 0
    for i in 0..<4 { v |= UInt32(d[off + i]) << (8 * UInt32(i)) }
    return v
}

// Campos chave=valor lidos de stdin, um registo por NUL (o ultimo NUL e opcional).
func readFields() -> [(String, String)] {
    let data = FileHandle.standardInput.readDataToEndOfFile()
    var fields: [(String, String)] = []
    for rec in data.split(separator: 0, omittingEmptySubsequences: true) {
        guard let a = String(data: Data(rec), encoding: .utf8) else { fail("campo em stdin nao e UTF-8") }
        guard let eq = a.firstIndex(of: "="), eq != a.startIndex else { fail("campo invalido em stdin: esperado chave=valor") }
        let key = String(a[..<eq])
        guard key.range(of: "^[a-z_][a-z0-9_]*$", options: .regularExpression) != nil else { fail("chave invalida: \(key)") }
        if fields.contains(where: { $0.0 == key }) { fail("chave repetida: \(key)") }
        fields.append((key, String(a[a.index(after: eq)...])))
    }
    return fields
}

func build(_ args: [String]) {
    var msgtype: UInt32? = nil
    var kind: UInt32 = 0
    var requestId: Int64 = 1
    var i = 0
    while i < args.count {
        let a = args[i]
        switch a {
        case "--msgtype":
            guard i + 1 < args.count, let v = UInt32(args[i + 1]) else { fail("--msgtype precisa de um inteiro") }
            msgtype = v; i += 2
        case "--kind":
            guard i + 1 < args.count, let v = UInt32(args[i + 1]) else { fail("--kind precisa de um inteiro") }
            kind = v; i += 2
        case "--request-id":
            // int64 nao negativo (D3): valores maiores sao recusados, sem abortar.
            guard i + 1 < args.count, let v = Int64(args[i + 1]), v >= 0 else { fail("--request-id tem de ser um inteiro entre 0 e 2^63-1") }
            requestId = v; i += 2
        default:
            // Nunca campos por argumento: seriam visiveis em `ps` (D2).
            fail("argumento invalido: \(a.contains("=") ? "os campos chave=valor vao por stdin, nunca por argumento" : a)")
        }
    }
    guard let type = msgtype else { fail("falta --msgtype") }
    guard let size = SIZE_BY_MSGTYPE[type] else { fail("msgtype \(type) nao suportado (1 = connect, 5 = disconnect)") }

    // Pacote zero-preenchido, do tamanho EXATO deste msgtype.
    var pkt = [UInt8](repeating: 0, count: size)
    var seen = Set<String>()
    for (key, value) in readFields() {
        guard let f = FIELDS.first(where: { $0.name == key }) else {
            fail("campo desconhecido na ipsec_conn_config: \(key)")
        }
        // O DISCONNECT so tem o 'server': nenhum campo pode cair fora do pacote.
        guard f.offset + fieldSize(f) <= size else { fail("campo \(key) nao existe no msgtype \(type)") }
        switch f.type {
        case .cstr(let size):
            let bytes = Array(value.utf8)
            // C-string com terminador: no maximo size-1 bytes (strlcpy do servidor).
            guard bytes.count <= size - 1 else { fail("\(key) tem \(bytes.count) bytes; maximo \(size - 1)") }
            for (j, b) in bytes.enumerated() { pkt[f.offset + j] = b }
        case .u32:
            guard let v = UInt32(value) else { fail("\(key) tem de ser um inteiro sem sinal de 32 bits") }
            putU32(v, at: f.offset, in: &pkt)
        }
        seen.insert(key)
    }
    for r in REQUIRED_BY_MSGTYPE[type]! where !seen.contains(r) { fail("falta o campo \(r)") }

    let header: [String: UInt32] = [
        "length": UInt32(size),
        "kind": kind,
        "msgtype": type,
        "request_id_lo": UInt32(truncatingIfNeeded: UInt64(requestId)),
        "request_id_hi": UInt32(truncatingIfNeeded: UInt64(requestId) >> 32),
    ]
    for (n, name) in HEADER_SLOTS.enumerated() { putU32(header[name]!, at: n * 4, in: &pkt) }

    // Guarda final: nunca sai um pacote curto ou incoerente.
    guard pkt.count == size, Int(getU32(pkt, 0)) == pkt.count, getU32(pkt, 8) == type else {
        fail("pacote montado com tamanho incoerente (\(pkt.count) bytes); nada emitido", 1)
    }
    FileHandle.standardOutput.write(Data(pkt))
}

func jsonString(_ obj: Any) -> String {
    let data = try! JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])
    return String(data: data, encoding: .utf8)!
}

func parse() {
    let msg = [UInt8](FileHandle.standardInput.readDataToEndOfFile())
    guard msg.count >= HEADER_SIZE else { fail("mensagem com menos de \(HEADER_SIZE) bytes", 1) }
    var header: [String: Any] = [:]
    for (i, name) in HEADER_SLOTS.enumerated() { header[name] = Int(getU32(msg, i * 4)) }
    // Lido como UInt64 e devolvido como NSNumber sem sinal: qualquer valor
    // recebido (ate 2^64-1) e mostrado, nunca aborta (D3).
    let lo = UInt64(getU32(msg, 12)), hi = UInt64(getU32(msg, 16))
    header["request_id"] = NSNumber(value: lo | (hi << 32))
    // Nunca se le alem do fim: um pacote mais curto do que o minimo do seu
    // msgtype e recusado antes de tocar nos campos.
    let type = getU32(msg, 8)
    guard let need = SIZE_BY_MSGTYPE[type] else { fail("msgtype \(type) desconhecido; campos nao lidos", 1) }
    guard msg.count >= need else {
        fail("mensagem curta: \(msg.count) bytes, o msgtype \(type) exige \(need)", 1)
    }

    var fields: [String: Any] = [:]
    var used = [Bool](repeating: false, count: msg.count)
    for i in 0..<HEADER_SIZE { used[i] = true }
    var unterminated: [String] = []
    for f in FIELDS where f.offset + fieldSize(f) <= need {
        switch f.type {
        case .cstr(let size):
            let slice = Array(msg[f.offset..<(f.offset + size)])
            guard let nul = slice.firstIndex(of: 0) else { unterminated.append(f.name); continue }
            for j in 0..<nul { used[f.offset + j] = true }
            // A PSK (0.12.0) nunca sai em claro, nem no parse (D4).
            if nul > 0 { fields[f.name] = f.name == "preshared_key" ? "<REDIGIDO>" : String(decoding: slice[0..<nul], as: UTF8.self) }
        case .u32:
            for j in 0..<4 { used[f.offset + j] = true }
            let v = getU32(msg, f.offset)
            if v != 0 { fields[f.name] = Int(v) }
        }
    }
    // Zero-fill: bytes diferentes de zero fora do conteudo dos campos conhecidos.
    var stray = 0
    for i in 0..<msg.count where !used[i] && msg[i] != 0 { stray += 1 }
    print(jsonString([
        "header": header,
        "packet_bytes": msg.count,
        "length_ok": (header["length"] as! Int) == msg.count,
        "size_ok": msg.count == need,
        "fields": fields,
        "unterminated": unterminated,
        "nonzero_outside_fields": stray,
    ]))
}

func layout() {
    var map: [[String: Any]] = []
    for f in FIELDS {
        var e: [String: Any] = ["name": f.name, "offset": f.offset, "size": fieldSize(f), "source": f.source]
        switch f.type { case .cstr: e["type"] = "char[]"; case .u32: e["type"] = "uint32" }
        map.append(e)
    }
    print(jsonString(["header_size": HEADER_SIZE, "header_slots": HEADER_SLOTS,
                      "header_confirmed": HEADER_CONFIRMED, "struct": "ipsec_conn_config",
                      "struct_size": STRUCT_SIZE, "packet_size": PACKET_SIZE,
                      "disconnect_size": DISCONNECT_SIZE, "fields": map]))
}


// ---------------------------------------------------------------------------
// send: envio real (sec. 9.0: socket UNIX cru, sem WebSocket/nanomsg).
// Le o pacote de stdin, repete a guarda de tamanho ANTES de abrir o socket
// (tamanho exato do msgtype, comprimento declarado, kind 0), escreve-o inteiro
// e le as respostas: a 1.a com --timeout; com --listen S (0.10.0, sec. 16)
// continua a ler no MESMO fd ate um evento decisivo, eof, erro, S segundos
// desde o envio ou 64 mensagens / 1 MiB. Saida: um JSON numa linha, sempre:
//   reply (1.a mensagem ou null), replies (n.o), events ("msgtype:code,..."),
//   final_msgtype/final_code/final_event/final_reason/final_detail (a ultima),
//   reply_status (ok = parou num evento decisivo | eof | timeout | prazo | limite | erro).
// Codigos: 0 enviado (com ou sem resposta), 1 guarda/escrita/resposta
// invalida, 8 ninguem a escutar (ENOENT/ECONNREFUSED), 9 sem permissao.
// Cada resposta: cabecalho de 20 bytes (comprimento, kind, msgtype) + corpo;
// ver describeReply. A razao do p1down/racoon_error sai so como texto
// imprimivel (ate 512 caracteres); o corpo bruto nunca sai daqui.
// ---------------------------------------------------------------------------
let REPLY_MAX = 0x10000          // uma mensagem (racoon_error ~0x1400 B)
let REPLY_MAX_MSGS = 64
let REPLY_MAX_TOTAL = 0x100000   // 1 MiB no total

func emit(_ obj: [String: Any], _ code: Int32) -> Never {
    print(jsonString(obj))
    exit(code)
}

func readExactly(_ fd: Int32, _ n: Int) -> (data: [UInt8], status: String) {
    var buf = [UInt8](repeating: 0, count: n)
    var got = 0
    while got < n {
        let r = buf.withUnsafeMutableBytes { p in Darwin.recv(fd, p.baseAddress! + got, n - got, 0) }
        if r > 0 { got += r; continue }
        if r == 0 { return (Array(buf[0..<got]), "eof") }
        if errno == EINTR { continue }
        if errno == EAGAIN || errno == EWOULDBLOCK { return (Array(buf[0..<got]), "timeout") }
        return (Array(buf[0..<got]), "erro: " + String(cString: strerror(errno)))
    }
    return (buf, "ok")
}

// Lanca `fct-msg hold` com o socket no stdin, noutra sessao (sobrevive ao terminal),
// sem mais nenhum fd, com ambiente vazio e argv sem dados: o processo nunca ve
// segredos. Grava "pid inicio" em `file` (600, rename atomico) ANTES de devolver
// (0.14.7); se nao conseguir, termina o processo: nunca fica um sem registo.
// INT/TERM/HUP esperam ate o registo estar feito. Devolve o pid, ou 0 se falhar.
func spawnHolder(_ fd: Int32, _ file: String) -> pid_t {
    var block = sigset_t(), old = sigset_t(), none = sigset_t(), all = sigset_t()
    sigemptyset(&block); sigemptyset(&none); sigfillset(&all)
    for s in [SIGINT, SIGTERM, SIGHUP] { sigaddset(&block, s) }
    sigprocmask(SIG_BLOCK, &block, &old)
    defer { sigprocmask(SIG_SETMASK, &old, nil) }
    var size = UInt32(PATH_MAX)
    var buf = [CChar](repeating: 0, count: Int(size))
    guard _NSGetExecutablePath(&buf, &size) == 0 else { return 0 }
    var fa: posix_spawn_file_actions_t?
    var at: posix_spawnattr_t?
    guard posix_spawn_file_actions_init(&fa) == 0, posix_spawnattr_init(&at) == 0 else { return 0 }
    defer { posix_spawn_file_actions_destroy(&fa); posix_spawnattr_destroy(&at) }
    posix_spawn_file_actions_adddup2(&fa, fd, 0)
    posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0)
    posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0)
    // Sinais por omissao e sem mascara: o SIGTERM do `down` tem de o terminar sempre.
    posix_spawnattr_setsigmask(&at, &none)
    posix_spawnattr_setsigdefault(&at, &all)
    posix_spawnattr_setflags(&at, Int16(POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF))
    var argv: [UnsafeMutablePointer<CChar>?] = [strdup("fct-msg"), strdup("hold"), nil]
    defer { argv.forEach { free($0) } }
    var envp: [UnsafeMutablePointer<CChar>?] = [nil]
    var pid: pid_t = 0
    guard posix_spawn(&pid, buf, &fa, &at, &argv, &envp) == 0 else { return 0 }
    if registerHolder(pid, file) { return pid }
    kill(pid, SIGKILL)
    return 0
}

// "pid inicio", com o inicio no formato do `LC_ALL=C TZ=UTC0 ps -o lstart=`.
func registerHolder(_ pid: pid_t, _ file: String) -> Bool {
    var info = proc_bsdinfo()
    let n = Int32(MemoryLayout<proc_bsdinfo>.size)
    guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, n) == n else { return false }
    var t = time_t(info.pbi_start_tvsec), tmv = tm()
    gmtime_r(&t, &tmv)
    var b = [CChar](repeating: 0, count: 64)
    guard strftime(&b, b.count, "%a %b %e %H:%M:%S %Y", &tmv) > 0 else { return false }
    let line = Array("\(pid) \(String(cString: b))\n".utf8), tmp = "\(file).\(getpid())"
    unlink(tmp)
    let f = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    guard f >= 0 else { return false }
    let w = write(f, line, line.count)
    guard close(f) == 0, w == line.count, rename(tmp, file) == 0 else { unlink(tmp); return false }
    return true
}

// Mantem o socket (stdin) aberto ate o fctctld o fechar, terminar a ligacao
// (msgtype 6, code 3) ou chegar um SIGTERM (`fctvpn down`). Nunca escreve nada.
func hold() -> Never {
    var st = stat()
    guard fstat(0, &st) == 0, (st.st_mode & S_IFMT) == S_IFSOCK else { fail("hold: o stdin nao e um socket") }
    var tv = timeval(tv_sec: 0, tv_usec: 0)
    setsockopt(0, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    while true {
        let (h, _) = readExactly(0, HEADER_SIZE)
        guard h.count == HEADER_SIZE else { exit(0) }
        let len = Int(getU32(h, 0))
        guard len >= HEADER_SIZE, len <= REPLY_MAX else {
            while readExactly(0, 4096).data.count == 4096 {}   // sem sincronismo: so descarta
            exit(0)
        }
        let (b, _) = readExactly(0, len - HEADER_SIZE)
        guard b.count == len - HEADER_SIZE else { exit(0) }
        if getU32(h, 8) == 6 && b.count >= 4 && getU32(b, 0) == 3 { exit(0) }
    }
}

func sendPacket(_ args: [String]) {
    var path: String? = nil
    var timeout = 5
    var listen = 0
    var holdFile: String? = nil
    var i = 0
    while i < args.count {
        switch args[i] {
        case "--hold":
            guard i + 1 < args.count, args[i + 1].hasPrefix("/") else { fail("--hold precisa de um caminho absoluto") }
            holdFile = args[i + 1]; i += 2
        case "--socket":
            guard i + 1 < args.count else { fail("--socket precisa de um caminho") }
            path = args[i + 1]; i += 2
        case "--timeout":
            guard i + 1 < args.count, let v = Int(args[i + 1]), v >= 1, v <= 120 else { fail("--timeout tem de ser um inteiro entre 1 e 120") }
            timeout = v; i += 2
        case "--listen":
            guard i + 1 < args.count, let v = Int(args[i + 1]), v >= 0, v <= 900 else { fail("--listen tem de ser um inteiro entre 0 e 900") }
            listen = v; i += 2
        default:
            fail("argumento invalido: \(args[i].contains("=") ? "os campos vao por stdin, nunca por argumento" : args[i])")
        }
    }
    guard let sockPath = path, sockPath.hasPrefix("/") else { fail("falta --socket com um caminho absoluto") }

    // Guarda no ponto de envio, antes de qualquer syscall de rede.
    let pkt = [UInt8](FileHandle.standardInput.readDataToEndOfFile())
    guard pkt.count >= HEADER_SIZE else {
        emit(["sent": false, "error": "guarda: pacote com \(pkt.count) bytes"], 1)
    }
    let type = getU32(pkt, 8)
    guard let need = SIZE_BY_MSGTYPE[type] else {
        emit(["sent": false, "error": "guarda: msgtype \(type) nao suportado"], 1)
    }
    guard pkt.count == need, Int(getU32(pkt, 0)) == need, getU32(pkt, 4) == 0 else {
        emit(["sent": false, "error": "guarda: pacote do msgtype \(type) com \(pkt.count) bytes (declarados \(getU32(pkt, 0)), kind \(getU32(pkt, 4))); exige exatamente \(need) e kind 0"], 1)
    }

    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let pathBytes = Array(sockPath.utf8)
    let cap = MemoryLayout.size(ofValue: addr.sun_path)
    guard pathBytes.count < cap else { fail("caminho do socket longo demais (\(pathBytes.count) bytes)") }
    withUnsafeMutableBytes(of: &addr.sun_path) { p in
        for (j, b) in pathBytes.enumerated() { p[j] = b }
        p[pathBytes.count] = 0
    }
    addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)

    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { emit(["sent": false, "error": "socket: " + String(cString: strerror(errno))], 1) }
    var one: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
    var tv = timeval(tv_sec: timeout, tv_usec: 0)
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

    let rc = withUnsafePointer(to: &addr) { p in
        p.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
    }
    if rc != 0 {
        let e = errno
        let msg = "connect: " + String(cString: strerror(e))
        close(fd)
        if e == ENOENT || e == ECONNREFUSED { emit(["sent": false, "error": msg], 8) }
        if e == EACCES || e == EPERM { emit(["sent": false, "error": msg], 9) }
        emit(["sent": false, "error": msg], 1)
    }

    var written = 0
    while written < pkt.count {
        let r = pkt.withUnsafeBytes { p in Darwin.send(fd, p.baseAddress! + written, pkt.count - written, 0) }
        if r > 0 { written += r; continue }
        if r < 0 && errno == EINTR { continue }
        let msg = "send: " + (r < 0 ? String(cString: strerror(errno)) : "0 bytes")
        close(fd)
        emit(["sent": false, "written": written, "error": msg], 1)
    }

    // Respostas (sec. 16): o fctctld responde no MESMO fd, primeiro com o ACK
    // (msgtype 6, code 1 = "aceite, a negociar") e DEPOIS, de forma assincrona,
    // com o resultado (8 p1up, 4 p1down, 6 racoon_error, 3 ligacao terminada). Com
    // --listen 0 le-se so a 1.a mensagem (como na 0.9.0); com --listen S le-se
    // em ciclo ate um evento decisivo, eof, erro, S segundos desde o envio, ou
    // os limites de mensagens/bytes. So entao close(fd).
    var out: [String: Any] = ["sent": true, "written": written, "msgtype": Int(type)]
    let deadline = Date().addingTimeInterval(Double(listen))
    var replies: [[String: Any]] = []
    var events: [String] = []
    var total = 0
    var endStatus = "ok"
    var exitCode: Int32 = 0
    var tunnelUp = false, phase1Up = false
    func finish() -> Never {
        // 0.14.6 (sec. 36): o tunel cai ~2 s depois de o fd de controlo fechar. Com
        // --hold, o MESMO socket passa para um processo que so o mantem aberto.
        if let hf = holdFile, tunnelUp || (phase1Up && endStatus == "prazo") {
            let pid = spawnHolder(fd, hf)
            if pid > 0 { out["holder_pid"] = Int(pid) }
        }
        close(fd)
        out["replies"] = replies.count
        out["events"] = events.joined(separator: ",")
        if let f = replies.first { out["reply"] = f } else { out["reply"] = NSNull() }
        if let last = replies.last {
            for (k, v) in last where ["msgtype", "code", "event", "reason", "detail", "text"].contains(k) {
                out["final_" + k] = v
            }
        }
        out["reply_status"] = endStatus
        emit(out, exitCode)
    }
    while true {
        if !replies.isEmpty {
            if listen == 0 { break }
            if replies.count >= REPLY_MAX_MSGS { endStatus = "limite (\(REPLY_MAX_MSGS) mensagens)"; break }
            if total >= REPLY_MAX_TOTAL { endStatus = "limite (\(total) bytes)"; break }
            let left = deadline.timeIntervalSinceNow
            if left < 0.05 { endStatus = "prazo"; break }
            var t = timeval(tv_sec: Int(left), tv_usec: Int32((left - Double(Int(left))) * 1e6))
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &t, socklen_t(MemoryLayout<timeval>.size))
        }
        let (hdr, st) = readExactly(fd, HEADER_SIZE)
        if hdr.isEmpty {
            // Sem (mais) mensagens: eof, ou nada dentro do timeout/prazo.
            endStatus = (st == "timeout" && !replies.isEmpty) ? "prazo" : st
            break
        }
        // A mensagem ja comecou: o resto vem logo a seguir, com o timeout normal.
        var t = timeval(tv_sec: timeout, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &t, socklen_t(MemoryLayout<timeval>.size))
        guard hdr.count == HEADER_SIZE else {
            endStatus = "cabecalho truncado (\(hdr.count) bytes, \(st))"; exitCode = 1; break
        }
        let rlen = Int(getU32(hdr, 0))
        var reply: [String: Any] = ["length": rlen, "kind": Int(getU32(hdr, 4)), "msgtype": Int(getU32(hdr, 8))]
        guard rlen >= HEADER_SIZE, rlen <= REPLY_MAX else {
            replies.append(reply); events.append("\(getU32(hdr, 8)):?")
            endStatus = "comprimento invalido (\(rlen))"; exitCode = 1; break
        }
        let (body, bst) = readExactly(fd, rlen - HEADER_SIZE)
        reply["body_bytes"] = body.count
        guard body.count == rlen - HEADER_SIZE else {
            replies.append(reply); events.append("\(getU32(hdr, 8)):?")
            endStatus = "corpo truncado (\(body.count) de \(rlen - HEADER_SIZE) bytes, \(bst))"; exitCode = 1; break
        }
        total += rlen
        let decisive = describeReply(body, msgtype: getU32(hdr, 8), into: &reply)
        replies.append(reply)
        events.append("\(getU32(hdr, 8)):" + ((reply["code"] as? Int).map { String($0) } ?? (reply["text"] != nil ? "txt" : "-")))
        if reply["event"] as? String == "p1up" { phase1Up = true }
        if reply["event"] as? String == "p2up" { tunnelUp = true }
        if decisive { endStatus = "ok"; break }
    }
    finish()
}

// Bytes imprimiveis (0x20-0x7e); o resto vira '?'. Nunca sai o corpo cru.
func printableString(_ b: ArraySlice<UInt8>, max: Int) -> String {
    let ok = { (c: UInt8) in c >= 0x20 && c < 0x7f }
    return String(decoding: b.prefix(max).map { ok($0) ? $0 : UInt8(ascii: "?") }, as: UTF8.self)
}

// Razao dos eventos com texto (sec. 18.1, RE do security): string C a partir
// do byte 0x4 do corpo (logo a seguir ao code), terminada em NUL, dentro de
// uma janela de 0x400 bytes (p1down: strlcpy; racoon_error: snprintf, capado).
// Le-se so ate ao 1.o NUL dessa janela; nao imprimiveis viram '?'.
let REASON_OFF = 0x4, REASON_WIN = 0x400
func reasonText(_ body: [UInt8], max: Int) -> String? {
    guard body.count > REASON_OFF else { return nil }
    let win = body[REASON_OFF..<min(REASON_OFF + REASON_WIN, body.count)]
    let s = win.prefix(while: { $0 != 0 })
    return s.isEmpty ? nil : printableString(s, max: max)
}

// Descreve uma resposta sem nunca devolver o corpo cru. Devolve true se a
// mensagem e decisiva (o resultado da negociacao: parar de ler).
// msgtype 6 = struct de resposta do ipsec_control (sec. 16.1), code no 1.o int32:
//   1 aceite / a negociar (NAO decisivo)   8 Phase 1 up (NAO decisivo: o fd fica aberto)
//   2 tunel de pe (decisivo, 0.14.6)
//   4 Phase 1 down + razao (decisivo)      6 racoon_error + razao (decisivo)
//   3 ligacao terminada (clear_ipsec_conn, sec. 19) + motivo int32 no byte 4, sem texto (decisivo)
// Outro msgtype: como na 0.9.0 (texto no inicio do corpo ou int32); decisivo
// so se for um codigo negativo ou texto (o fctctld recusou ou explicou).
let REASON_MAX = 512
func describeReply(_ body: [UInt8], msgtype: UInt32, into reply: inout [String: Any]) -> Bool {
    let printable = { (b: UInt8) in b >= 0x20 && b < 0x7f }
    if msgtype == 6 && body.count >= 4 {
        let code = Int(Int32(bitPattern: getU32(body, 0)))
        reply["code"] = code
        switch code {
        case 1: reply["event"] = "aceite"; return false
        // p1up NAO fecha: o fctctld pode abortar se o fd de controlo fechar
        // (log do CEO, 14/12: atividade parou logo apos o close da 0.9.0).
        case 8: reply["event"] = "p1up"; return false
        // Visto ao vivo a seguir ao p1up, com o tunel de pe (sec. 36).
        case 2: reply["event"] = "p2up"; return true
        case 4, 6:
            reply["event"] = code == 4 ? "p1down" : "racoon_error"
            if let r = reasonText(body, max: REASON_MAX) { reply["reason"] = r }
            // p1down: int32 extra no byte 0x404 (sub-codigo; sec. 18.1)
            if code == 4 && body.count >= 0x408 { reply["detail"] = Int(Int32(bitPattern: getU32(body, 0x404))) }
            return true
        case 3:
            reply["event"] = "terminada"
            if body.count >= 8 { reply["detail"] = Int(Int32(bitPattern: getU32(body, 4))) }
            return true
        default:
            reply["event"] = "desconhecido"; return code < 0
        }
    }
    if body.count >= 4 && body[0..<4].allSatisfy(printable) {
        let end = body.firstIndex(of: 0) ?? body.count
        reply["text"] = printableString(body[0..<end], max: 200)
        return true
    } else if body.count >= 4 {
        let code = Int(Int32(bitPattern: getU32(body, 0)))
        reply["code"] = code
        return code < 0
    }
    return false
}

// ---------------------------------------------------------------------------
// saml (0.14.0, re-fctctld.md sec. 26-28): SSO pelo browser do sistema, como o
// FortiTray no modo browser externo (fluxo confirmado ao vivo pelo chief, sec. 28):
//   1. escuta HTTP em 127.0.0.1 (--port; 0 = porta livre escolhida pelo sistema,
//      como o HTTPServer.startListeningDynamic do FortiTray);
//   2. POST <base>/saml_login? (application/x-www-form-urlencoded,
//      REDIRECT_PORT=<porta>&UID=<o UID lido do stdin>) -> HTML com
//      window.location="https://<gateway>/saml?<id>";
//   3. abre esse URL (so se for o mesmo esquema+host da base) no browser do
//      sistema (--opener, omissao /usr/bin/open); o utilizador faz o login no IdP.
//      Com --front-after S (0.15.0) abre em 2.o plano (`open -g`) e, sem redirect em
//      S segundos, avisa no stderr e traz o browser para a frente (uma vez);
//   4. o gateway redireciona o browser para o listener. Formato real (0.14.2, visto
//      na tentativa do CEO): ?tokenid=<hex>&username=<email>, que se usa direto.
//      Alternativa: ?id=<id> (openfortivpn), e entao
//   5. GET <base>/remote/saml/auth_id?id=<id> e extrai do HTML o tokenid e o
//      username (regexes do FortiTray, sec. 26.2 e resposta do security).
//   Pedidos sem query (favicon, etc.) levam 404 e continua-se a espera; uma query
//   sem tokenid nem id (ou com valores invalidos) da o codigo 12.
// Saida (stdout): "OK\n<tokenid>\n<username ou vazio>\n", mais "frente\n" se o browser
// teve de vir para a frente; em erro, "ERR <texto>\n"
// e o codigo de saida. O id do redirect e o tokenid NUNCA vao para argv nem
// stderr, e o texto de erro nunca os inclui. Sessao HTTP efemera: sem cookies nem
// cache (o login fica no browser do sistema). TLS validado pelo sistema (que vai
// buscar intermedios em falta por AIA); --ca-file junta ancoras (ex.: o
// intermedio publico que o gateway nao envia, sec. 26.6) SEM desligar a validacao
// do nome nem da cadeia. http:// so para 127.0.0.1 (o mock dos testes).
// Redirecionamentos HTTP so para o mesmo esquema+host.
// Codigos: 2 uso, 5 sem redirect do browser no tempo, 7 porta ocupada,
// 8 gateway (rede, TLS, HTTP != 200, resposta inesperada), 12 sem tokenid ou
// valor invalido, 13 browser.
// ---------------------------------------------------------------------------
let SAML_TOKEN_MAX = 128          // password e char[129] (sec. 11.2)
let SAML_USER_MAX = 64            // user e char[65]
let SAML_ID_MAX = 512
let SAML_REQ_MAX = 8192
let SAML_BODY_MAX = 1 << 20
let SAML_TOKEN_RE = "name=\"tokenid\" value=\"([^\"]+)\""
let SAML_USER_RE = "name=\"username\" value=\"([^\"]+)\""
let SAML_LOCATION_RE = "window\\.location\\s*=\\s*\"([^\"]+)\""
let SAML_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) vpn-cli"

func samlFail(_ msg: String, _ code: Int32) -> Never {
    FileHandle.standardOutput.write(("ERR " + msg + "\n").data(using: .utf8)!)
    exit(code)
}

// id do redirect: caracteres de URL "seguros" e base64; nada de controlo nem espacos.
func samlIdValid(_ s: String) -> Bool {
    guard !s.isEmpty, s.utf8.count <= SAML_ID_MAX else { return false }
    return s.unicodeScalars.allSatisfy { c in
        (c >= "A" && c <= "Z") || (c >= "a" && c <= "z") || (c >= "0" && c <= "9") || "-._~+/=".unicodeScalars.contains(c)
    }
}

// Percent-encoding estrito (so A-Z a-z 0-9 - . _ ~ ficam): um '+' nao vira espaco.
func pctEncode(_ s: String) -> String {
    var out = ""
    for b in s.utf8 {
        let c = Character(UnicodeScalar(b))
        if (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a) || (b >= 0x30 && b <= 0x39) || "-._~".contains(c) {
            out.append(c)
        } else {
            out += String(format: "%%%02X", b)
        }
    }
    return out
}

func printableAscii(_ s: String, max: Int) -> Bool {
    guard !s.isEmpty, s.utf8.count <= max else { return false }
    return s.utf8.allSatisfy { $0 >= 0x21 && $0 <= 0x7e }
}

func samlRespond(_ c: Int32, _ status: String, _ body: String) {
    let b = Array(body.utf8)
    let head = "HTTP/1.1 \(status)\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: \(b.count)\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n"
    let all = Array(head.utf8) + b
    _ = all.withUnsafeBytes { write(c, $0.baseAddress, $0.count) }
}

// O que o redirect do gateway trouxe (0.14.2, sec. 28.7):
//   .token: ?tokenid=<t>&username=<u> diretamente na query (o formato que o gateway
//           real usa: tokenid em hex, username um email); sem passo auth_id;
//   .id:    ?id=<id> (formato do openfortivpn): troca-se no auth_id (alternativa);
//   .bad:   pedido com query mas sem tokenid nem id, ou com valores invalidos.
// Os textos de .bad nunca levam os valores.
enum SamlRedirect { case token(String, String), id(String), bad(String) }

// Le um pedido HTTP do browser. Sem query (favicon, etc.) -> 404 e nil (continua-se a
// espera). Os parametros chegam ja sem percent-encoding (URLComponents.queryItems;
// '+' fica '+', como no RFC 3986).
func samlHandle(_ c: Int32) -> SamlRedirect? {
    var chunk = [UInt8](repeating: 0, count: 2048)
    // Fecho suave em TODAS as respostas (Connection: close): espera-se ate 1 s que
    // o browser feche primeiro, para o TIME_WAIT ficar do lado dele.
    defer {
        var tv1 = timeval(tv_sec: 1, tv_usec: 0)
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv1, socklen_t(MemoryLayout<timeval>.size))
        while read(c, &chunk, chunk.count) > 0 {}
        close(c)
    }
    var one: Int32 = 1
    setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
    var tv = timeval(tv_sec: 5, tv_usec: 0)
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    var buf = [UInt8]()
    while buf.count < SAML_REQ_MAX {
        let n = read(c, &chunk, chunk.count)
        if n <= 0 { break }
        buf += chunk[0..<n]
        if buf.count >= 4 && String(decoding: buf, as: UTF8.self).contains("\r\n\r\n") { break }
    }
    guard let firstLine = String(decoding: buf, as: UTF8.self).components(separatedBy: "\r\n").first, !firstLine.isEmpty else { return nil }
    let parts = firstLine.split(separator: " ")
    guard parts.count == 3, parts[0] == "GET", parts[1].hasPrefix("/") else {
        samlRespond(c, "405 Method Not Allowed", "<html><body>fctvpn: pedido invalido</body></html>")
        return nil
    }
    let items = URLComponents(string: "http://127.0.0.1" + parts[1])?.queryItems ?? []
    func q(_ name: String) -> String? { items.first(where: { $0.name == name })?.value }
    // 0.14.7: tira o tokenid do endereco (historico do browser); best effort.
    let clean = "<script>history.replaceState(null,\"\",\"/\")</script>"
    // 0.15.0: tenta fechar o separador; o browser pode recusar (nao foi aberto por script).
    let okPage = "<html><body>\(clean)<script>window.close()</script><p>fctvpn: login SSO recebido. Pode fechar esta janela.</p></body></html>"
    let badPage = "<html><body>\(clean)<p>fctvpn: o redirect do login SSO nao foi aceite; veja a mensagem no terminal. Pode fechar esta janela.</p></body></html>"
    if let tok = q("tokenid") {
        guard printableAscii(tok, max: SAML_TOKEN_MAX) else {
            samlRespond(c, "200 OK", badPage)
            return .bad("o tokenid do redirect tem \(tok.utf8.count) bytes ou caracteres invalidos; o campo password aceita no maximo \(SAML_TOKEN_MAX) ASCII visiveis")
        }
        let user = q("username") ?? ""
        guard user.isEmpty || printableAscii(user, max: SAML_USER_MAX) else {
            samlRespond(c, "200 OK", badPage)
            return .bad("o username do redirect e invalido (maximo \(SAML_USER_MAX) ASCII visiveis)")
        }
        samlRespond(c, "200 OK", okPage)
        return .token(tok, user)
    }
    if let id = q("id"), samlIdValid(id) {
        samlRespond(c, "200 OK", okPage)
        return .id(id)
    }
    if !items.isEmpty {
        samlRespond(c, "200 OK", badPage)
        return .bad("o redirect do gateway nao trouxe tokenid nem id (login SSO recusado?)")
    }
    samlRespond(c, "404 Not Found", "<html><body>fctvpn: nada aqui</body></html>")
    return nil
}

func samlRunOpener(_ opener: String, _ args: [String]) -> String? {   // nil = correu bem
    let p = Process()
    p.executableURL = URL(fileURLWithPath: opener)
    p.arguments = args
    p.standardInput = FileHandle.nullDevice
    p.standardOutput = FileHandle.nullDevice
    p.standardError = FileHandle.nullDevice
    do { try p.run() } catch { return opener }
    p.waitUntilExit()
    return p.terminationStatus == 0 ? nil : "\(opener) saiu com \(p.terminationStatus)"
}

func samlOpen(_ opener: String, _ url: String, background: Bool) {
    if let e = samlRunOpener(opener, (background ? ["-g"] : []) + [url]) { samlFail("nao consegui abrir o browser (\(e))", 13) }
}

// Ativa o browser por omissao SEM reabrir o URL: um 2.o separador recomecaria o login.
// So se nao der e que o URL volta a abrir, agora a frente. Nunca falha: continua a espera.
func samlBringToFront(_ opener: String, _ url: String) {
    FileHandle.standardError.write("fctvpn: SSO: e preciso fazer login. Conclua-o na janela do browser, que vem agora para a frente; o fctvpn continua a espera\n".data(using: .utf8)!)
    if let u = URL(string: url), let app = LSCopyDefaultApplicationURLForURL(u as CFURL, .viewer, nil)?.takeRetainedValue() as URL?,
       samlRunOpener(opener, ["-a", app.path]) == nil { return }
    _ = samlRunOpener(opener, [url])
}

func samlLoopback(_ port: UInt16) -> sockaddr_in {
    var a = sockaddr_in()
    a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    a.sin_family = sa_family_t(AF_INET)
    a.sin_port = port.bigEndian
    a.sin_addr.s_addr = inet_addr("127.0.0.1")
    return a
}

// Ha alguem a escutar em 127.0.0.1:port (ex.: o FortiTray com o SSO aberto)?
// Com SO_REUSEADDR o BSD deixaria fazer bind ao 127.0.0.1 por cima de um listener
// em 0.0.0.0: esta sonda evita roubar-lhe o redirect. So para portas fixas.
func samlPortBusy(_ port: UInt16) -> Bool {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    if fd < 0 { return false }
    defer { close(fd) }
    var a = samlLoopback(port)
    let rc = withUnsafePointer(to: &a) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
    return rc == 0
}

// Abre o listener em 127.0.0.1:port (0 = porta livre). Devolve o fd e a porta real.
func samlListen(port: UInt16) -> (fd: Int32, port: UInt16) {
    if port != 0 && samlPortBusy(port) { samlFail("a porta 127.0.0.1:\(port) ja esta em uso (o FortiClient com o SSO aberto?)", 7) }
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    if fd < 0 { samlFail("socket: \(String(cString: strerror(errno)))", 7) }
    // SO_REUSEADDR: so para um TIME_WAIT de um `fctvpn up` anterior nao bloquear uma
    // porta fixa (um listener vivo ja foi recusado pela sonda acima).
    var one: Int32 = 1
    if port != 0 { setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size)) }
    var a = samlLoopback(port)
    let rc = withUnsafePointer(to: &a) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
    if rc != 0 {
        let e = errno; close(fd)
        samlFail(e == EADDRINUSE ? "a porta 127.0.0.1:\(port) ja esta em uso (o FortiClient com o SSO aberto?)"
                                 : "nao consegui escutar em 127.0.0.1:\(port) (\(String(cString: strerror(e))))", 7)
    }
    guard listen(fd, 8) == 0 else { close(fd); samlFail("listen 127.0.0.1:\(port) falhou", 7) }
    var got = sockaddr_in(); var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    let grc = withUnsafeMutablePointer(to: &got) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
    }
    guard grc == 0, got.sin_addr.s_addr == inet_addr("127.0.0.1") else { close(fd); samlFail("o listener nao ficou em 127.0.0.1", 7) }
    return (fd, UInt16(bigEndian: got.sin_port))
}

func samlAccept(_ fd: Int32, port: UInt16, deadline: Date, frontAt: Date?, front: () -> Void) -> SamlRedirect {
    var frontAt = frontAt
    while true {
        if let f = frontAt, f.timeIntervalSinceNow <= 0 { frontAt = nil; front() }
        let left = deadline.timeIntervalSinceNow
        if left <= 0 { close(fd); samlFail("sem redirect do browser para 127.0.0.1:\(port) dentro do tempo (login nao concluido?)", 5) }
        var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        if poll(&p, 1, Int32(min(left, 1.0) * 1000) + 1) <= 0 { continue }
        let c = accept(fd, nil, nil)
        if c < 0 { continue }
        if let r = samlHandle(c) { close(fd); return r }
    }
}

// Le os certificados PEM de um ficheiro (ancoras extra para o TLS do gateway).
func samlLoadCerts(_ path: String) -> [SecCertificate] {
    guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { fail("saml: nao consegui ler --ca-file") }
    var certs = [SecCertificate]()
    let blocks = text.components(separatedBy: "-----BEGIN CERTIFICATE-----").dropFirst()
    for b in blocks {
        guard let body = b.components(separatedBy: "-----END CERTIFICATE-----").first,
              let der = Data(base64Encoded: body.components(separatedBy: .whitespacesAndNewlines).joined()),
              let c = SecCertificateCreateWithData(nil, der as CFData) else { fail("saml: --ca-file com um certificado PEM invalido") }
        certs.append(c)
    }
    guard !certs.isEmpty, certs.count <= 8 else { fail("saml: --ca-file sem certificados PEM (ou mais de 8)") }
    return certs
}

final class SamlSessionDelegate: NSObject, URLSessionTaskDelegate {
    let scheme: String, host: String, anchors: [SecCertificate]
    init(scheme: String, host: String, anchors: [SecCertificate]) { self.scheme = scheme; self.host = host; self.anchors = anchors }
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        let ok = request.url?.scheme?.lowercased() == scheme && request.url?.host?.lowercased() == host
        completionHandler(ok ? request : nil)
    }
    // Sem --ca-file: validacao normal do sistema. Com --ca-file: a mesma avaliacao
    // (politica SSL com o nome do host), com as ancoras do ficheiro JUNTAS as do
    // sistema. Nunca se aceita uma cadeia que nao valide.
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust, !anchors.isEmpty else {
            completionHandler(.performDefaultHandling, nil); return
        }
        SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, challenge.protectionSpace.host as CFString))
        SecTrustSetAnchorCertificates(trust, anchors as CFArray)
        SecTrustSetAnchorCertificatesOnly(trust, false)
        if SecTrustEvaluateWithError(trust, nil) {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
}

final class SamlResult: @unchecked Sendable { var status = 0; var body: Data?; var error: String? }

// Erros de TLS do NSURLErrorDomain (-1200...-1206, -2000): a mensagem aponta o --ca-file.
func samlErrorText(_ e: NSError) -> String {
    if e.domain == NSURLErrorDomain && ((-1206 ... -1200).contains(e.code) || e.code == -2000 || e.code == -999) {
        return "certificado TLS do gateway nao validou (\(e.domain) \(e.code)); se o gateway nao envia o intermedio, ver FORTICLIENT_SAML_CA_FILE"
    }
    return "\(e.domain) \(e.code)"
}

func samlFetch(_ req: URLRequest, timeout: Double, anchors: [SecCertificate]) -> SamlResult {
    let cfg = URLSessionConfiguration.ephemeral
    cfg.httpCookieStorage = nil
    cfg.httpShouldSetCookies = false
    cfg.urlCache = nil
    cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
    cfg.timeoutIntervalForRequest = timeout
    cfg.timeoutIntervalForResource = timeout
    let url = req.url!
    let delegate = SamlSessionDelegate(scheme: url.scheme?.lowercased() ?? "", host: url.host?.lowercased() ?? "", anchors: anchors)
    let session = URLSession(configuration: cfg, delegate: delegate, delegateQueue: nil)
    let res = SamlResult()
    let sem = DispatchSemaphore(value: 0)
    session.dataTask(with: req) { d, r, e in
        if let e = e as NSError? { res.error = samlErrorText(e) }
        res.status = (r as? HTTPURLResponse)?.statusCode ?? 0
        res.body = d
        sem.signal()
    }.resume()
    if sem.wait(timeout: .now() + timeout + 2) == .timedOut { res.error = "sem resposta em \(Int(timeout)) s" }
    session.invalidateAndCancel()
    return res
}

func firstMatch(_ pattern: String, _ s: String) -> String? {
    guard let re = try? NSRegularExpression(pattern: pattern) else { return nil }
    let ns = s as NSString
    guard let m = re.firstMatch(in: s, range: NSRange(location: 0, length: ns.length)), m.numberOfRanges > 1,
          m.range(at: 1).location != NSNotFound else { return nil }
    return ns.substring(with: m.range(at: 1))
}

func samlHtml(_ r: SamlResult, _ what: String) -> String {
    if let e = r.error { samlFail("o gateway nao respondeu ao \(what) (\(e))", 8) }
    guard r.status == 200 else { samlFail("o gateway respondeu HTTP \(r.status) ao \(what)", 8) }
    guard let d = r.body, !d.isEmpty, d.count <= SAML_BODY_MAX else { samlFail("resposta do \(what) vazia ou grande demais", 8) }
    return String(decoding: d, as: UTF8.self)
}

func saml(_ args: [String]) {
    var base = "", port = -1, timeout = 0.0, httpTimeout = 15.0, frontAfter = 0.0, opener = "/usr/bin/open", caFile = ""
    var i = 0
    func val() -> String { i += 1; guard i < args.count else { fail("saml: falta o valor de \(args[i - 1])") }; return args[i] }
    while i < args.count {
        switch args[i] {
        case "--base": base = val()
        case "--port": port = Int(val()) ?? -1
        case "--timeout": timeout = Double(Int(val()) ?? 0)
        case "--http-timeout": httpTimeout = Double(Int(val()) ?? 0)
        case "--front-after": frontAfter = Double(Int(val()) ?? -1)
        case "--opener": opener = val()
        case "--ca-file": caFile = val()
        default: fail("saml: opcao desconhecida: \(args[i])")
        }
        i += 1
    }
    guard (0...65535).contains(port) else { fail("saml: --port invalido (0 = porta livre)") }
    guard timeout >= 1, timeout <= 3600, httpTimeout >= 1, httpTimeout <= 120 else { fail("saml: --timeout/--http-timeout invalido") }
    guard frontAfter >= 0, frontAfter <= 60 else { fail("saml: --front-after tem de ser um inteiro entre 0 (abre logo a frente) e 60") }
    guard opener.hasPrefix("/") else { fail("saml: --opener tem de ser um caminho absoluto") }
    // 0.14.4 (sec. 31): o UID liga o login SSO a credencial EAP (vai tambem no user,
    // 0x94). Vem por stdin, nunca por argv, e e obrigatorio.
    let uid = String(decoding: FileHandle.standardInput.readDataToEndOfFile(), as: UTF8.self)
    guard !uid.isEmpty, (uid.utf8.count <= SAML_USER_MAX && uid.unicodeScalars.allSatisfy { CharacterSet.alphanumerics.contains($0) || "-_.".unicodeScalars.contains($0) } && uid.allSatisfy { $0.isASCII }) else {
        fail("saml: UID em falta ou invalido no stdin")
    }
    guard caFile.isEmpty || caFile.hasPrefix("/") else { fail("saml: --ca-file tem de ser um caminho absoluto") }
    guard let bu = URL(string: base), let scheme = bu.scheme?.lowercased(), let host = bu.host?.lowercased(), !host.isEmpty,
          bu.path.isEmpty || bu.path == "/", bu.query == nil, bu.user == nil,
          scheme == "https" || (scheme == "http" && host == "127.0.0.1") else {
        fail("saml: --base tem de ser https://host[:porta] (http:// so para 127.0.0.1)")
    }
    let anchors = caFile.isEmpty ? [] : samlLoadCerts(caFile)
    let b = base.hasSuffix("/") ? String(base.dropLast()) : base
    let deadline = Date().addingTimeInterval(timeout)

    // 1. Listener primeiro: a porta real vai no POST.
    let (fd, realPort) = samlListen(port: UInt16(port))

    // 2. POST /saml_login? -> window.location com o URL do login.
    var post = URLRequest(url: URL(string: b + "/saml_login?")!)
    post.httpMethod = "POST"
    post.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
    post.setValue("text/html", forHTTPHeaderField: "Accept")
    post.setValue(SAML_UA, forHTTPHeaderField: "User-Agent")
    // O campo UID vai SEMPRE: sem ele o gateway fecha a ligacao sem resposta (0.14.1).
    post.httpBody = ("REDIRECT_PORT=\(realPort)&UID=" + pctEncode(uid)).data(using: .utf8)
    let startHtml = samlHtml(samlFetch(post, timeout: httpTimeout, anchors: anchors), "saml_login")
    guard let loc = firstMatch(SAML_LOCATION_RE, startHtml), let lu = URL(string: loc),
          lu.scheme?.lowercased() == scheme, lu.host?.lowercased() == host, lu.user == nil,
          lu.path == "/saml", loc.utf8.count <= 2048, printableAscii(loc, max: 2048) else {
        close(fd); samlFail("a resposta do saml_login nao tem um window.location para \(scheme)://\(host)/saml (resposta inesperada)", 8)
    }

    // 3. Browser do sistema no URL do login; 4. espera pelo redirect.
    samlOpen(opener, loc, background: frontAfter > 0)
    var id: String, shown = ""
    switch samlAccept(fd, port: realPort, deadline: deadline, frontAt: frontAfter > 0 ? Date().addingTimeInterval(frontAfter) : nil,
                      front: { shown = "frente\n"; samlBringToFront(opener, loc) }) {
    case .bad(let why): samlFail(why, 12)
    case .token(let token, let user):
        // 5a. Formato do gateway real (0.14.2): tokenid e username no proprio redirect.
        FileHandle.standardOutput.write(("OK\n" + token + "\n" + user + "\n" + shown).data(using: .utf8)!)
        exit(0)
    case .id(let i): id = i
    }

    // 5b. Alternativa (?id=): auth_id -> tokenid e username.
    guard let authURL = URL(string: b + "/remote/saml/auth_id?id=" + pctEncode(id)) else { samlFail("id do redirect invalido", 12) }
    id = ""
    var get = URLRequest(url: authURL)
    get.setValue("text/html", forHTTPHeaderField: "Accept")
    get.setValue(SAML_UA, forHTTPHeaderField: "User-Agent")
    let html = samlHtml(samlFetch(get, timeout: httpTimeout, anchors: anchors), "auth_id")
    guard let token = firstMatch(SAML_TOKEN_RE, html) else { samlFail("a resposta do auth_id nao tem tokenid (login SSO recusado ou expirado?)", 12) }
    guard printableAscii(token, max: SAML_TOKEN_MAX) else {
        samlFail("o tokenid tem \(token.utf8.count) bytes ou caracteres invalidos; o campo password aceita no maximo \(SAML_TOKEN_MAX) ASCII visiveis", 12)
    }
    var user = ""
    if let u = firstMatch(SAML_USER_RE, html) {
        guard printableAscii(u, max: SAML_USER_MAX) else { samlFail("o username devolvido pelo SSO e invalido (maximo \(SAML_USER_MAX) ASCII visiveis)", 12) }
        user = u
    }
    FileHandle.standardOutput.write(("OK\n" + token + "\n" + user + "\n" + shown).data(using: .utf8)!)
    exit(0)
}

let argv = Array(CommandLine.arguments.dropFirst())
guard let cmd = argv.first else { fail("uso: build | parse | layout | send | saml") }
switch cmd {
case "build": build(Array(argv.dropFirst()))
case "parse": parse()
case "layout": layout()
case "send": sendPacket(Array(argv.dropFirst()))
case "hold": hold()
case "saml": saml(Array(argv.dropFirst()))
default: fail("comando desconhecido: \(cmd)")
}

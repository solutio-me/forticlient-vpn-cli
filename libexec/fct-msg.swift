// fct-msg: builds and reads messages of the FortiClient control protocol
// (/var/run/fctvpnctrl.sock). build/parse/layout are in memory only; ONLY the
// `send` subcommand opens a socket (AF_UNIX, the path given in --socket), and ONLY
// `saml` (0.14.0) listens on 127.0.0.1 and speaks HTTPS with the gateway (saml_login, auth_id).
//
// Format (docs/re-fctctld.md, sec. 10, 11 and 12, static RE):
//   CONNECT    (msgtype 1): [header 20 B][ipsec_conn_config C struct, 0x72ac B] = 0x72c0
//   DISCONNECT (msgtype 5): [header 20 B][server, char[128]]                    = 0x94
// The body is NOT NSKeyedArchiver (sec. 11.1). handle_ipsec_connect does a FIXED-length
// memcpy (0x72ac) from byte 0x14, without validating the size
// received; handler 5 reads only the 'server' (0x14, 128 B; sec. 12.3). A packet
// shorter than each msgtype's minimum would make fctctld (root) read past the
// buffer. Therefore build ALWAYS produces the exact size, zero-filled, and
// refuses to emit anything else.
//
// Usage:
//   printf 'key=value\0...' | fct-msg build --msgtype N [--kind N] [--request-id N]  > message
//   fct-msg parse < message                                                         > JSON
//   fct-msg layout                                                                  > layout JSON
//   fct-msg send --socket PATH [--timeout S] [--listen S] [--hold FILE] < message   > replies JSON
//   fct-msg hold < already-connected socket                (only launched by `send --hold`)
//   fct-msg saml --base https://H:P --port N --timeout S [--http-timeout S] [--front-after S] [--opener P] [--ca-file F] < UID > OK/tokenid/username
//
// The fields (key=value) arrive ONLY over stdin, separated by NUL: never over
// arguments, which any user process sees with `ps` (D2). The
// arguments carry only numbers (kind, msgtype, request_id) and, in `send`, the
// socket path and the timeout. The `send` packet also arrives over stdin.

import Foundation
import CoreServices   // default browser (saml --front-after)

// ---------------------------------------------------------------------------
// 20-byte header, little-endian (re-fctctld.md sec. 10.3 and 11.3):
//   offset 0  int32  TOTAL length (header + body) = 0x72c0            confirmed
//   offset 4  int32  kind: 0 = ipsec_control channel                  confirmed
//   offset 8  int32  msgtype: 1 = connect, 5 = disconnect             confirmed
//   offset 12 uint64 request_id (correlation). WRITTEN with --request-id (not
//                    zero); the server NEVER reads offsets 12 and 16 (sec. 10.5,
//                    11.5). Limited to int64 (D3).
// ---------------------------------------------------------------------------
let HEADER_SIZE = 20
let HEADER_SLOTS = ["length", "kind", "msgtype", "request_id_lo", "request_id_hi"]
let HEADER_CONFIRMED = ["length", "kind", "msgtype"]
let STRUCT_SIZE = 0x72ac                    // sizeof(ipsec_conn_config), sec. 11.1
let PACKET_SIZE = HEADER_SIZE + STRUCT_SIZE // 0x72c0 = 29376: CONNECT
let DISCONNECT_SIZE = HEADER_SIZE + 128     // 0x94 = 148: header + server (sec. 12.3)
let MSGTYPE_CONNECT: UInt32 = 1
let MSGTYPE_DISCONNECT: UInt32 = 5
// EXACT size of each packet, per msgtype. Any other msgtype is not built.
let SIZE_BY_MSGTYPE: [UInt32: Int] = [MSGTYPE_CONNECT: PACKET_SIZE, MSGTYPE_DISCONNECT: DISCONNECT_SIZE]

// ipsec_conn_config fields that we fill. ABSOLUTE offsets, counting from the
// start of the packet. Everything else stays zero, as _ipsec_init_conn_config does
// (bzero(0x72ac)) before filling. 'source' says where the offset comes from; the VALUE
// of each field comes from bin/fctvpn (real profile, sec. 12.1).
enum FieldType { case cstr(Int), u32 }
struct FieldDef { let name: String; let offset: Int; let type: FieldType; let source: String }
let FIELDS: [FieldDef] = [
    FieldDef(name: "server",               offset: 0x014,  type: .cstr(128), source: "disasm: leaq 0x14(%rbx) + _resolv_addr (11.2); only DISCONNECT field (12.3)"),
    FieldDef(name: "user",                 offset: 0x094,  type: .cstr(65),  source: "disasm: cmpb $0,0x94(%rbx) (11.2, 12.2)"),
    FieldDef(name: "password",             offset: 0x0d5,  type: .cstr(129), source: "disasm: cmpb $0,0xd5(%rbx) (11.2, 12.2)"),
    FieldDef(name: "auth_method",          offset: 0x158,  type: .u32,       source: "disasm: cmpl $1,0x158(%rbx) (11.2, 12.2)"),
    FieldDef(name: "cert_storage",         offset: 0x15c,  type: .u32,       source: "disasm: cmpl $1,0x15c(%rbx) (11.2, 12.2)"),
    FieldDef(name: "preshared_key",        offset: 0x160,  type: .cstr(81),  source: "fcconfig schema (11.2, computed)"),
    FieldDef(name: "adv_settings_enabled", offset: 0x4760, type: .u32,       source: "disasm: cmpl $0,0x4760(%rbx) (11.2, 12.2)"),
    FieldDef(name: "ike_version",          offset: 0x4764, type: .u32,       source: "disasm _ipsec_init_conn_adv_settings (12.1)"),
    FieldDef(name: "ike_eap_method",       offset: 0x4768, type: .u32,       source: "disasm _ipsec_init_conn_adv_settings (12.1)"),
    FieldDef(name: "external_browser",     offset: 0x476c, type: .u32,       source: "disasm _ipsec_init_conn_adv_settings (12.1)"),
    FieldDef(name: "fido_auth",            offset: 0x4770, type: .u32,       source: "disasm _ipsec_init_conn_adv_settings (12.1)"),
    FieldDef(name: "sso_enabled",          offset: 0x4774, type: .u32,       source: "disasm _ipsec_init_conn_adv_settings (12.1)"),
    FieldDef(name: "ike_saml_port",        offset: 0x4778, type: .u32,       source: "disasm _ipsec_init_conn_adv_settings (12.1)"),
    FieldDef(name: "exg_mode", offset: 0x477c, type: .cstr(16), source: "fcconfig export (13.1): char[16] confirmed"),
    FieldDef(name: "dh_group", offset: 0x478c, type: .u32, source: "fcconfig export, anchor -0x5938 (13.2)"),
    FieldDef(name: "dh_groups_new", offset: 0x4790, type: .cstr(0x200), source: "13.2; 20.4a: phase 1 DH group string read by iked_conf_gen_config_file (struct+0x477c); empty => \"5\""),
    FieldDef(name: "proposals", offset: 0x4990, type: .cstr(0x200), source: "fcconfig export, anchor -0x5938 (13.2)"),
    FieldDef(name: "key_life", offset: 0x4b90, type: .u32, source: "fcconfig export, anchor -0x5938 (13.2)"),
    FieldDef(name: "dpd_enabled", offset: 0x4b94, type: .u32, source: "fcconfig export, anchor -0x5938 (13.2)"),
    FieldDef(name: "natt_enabled", offset: 0x4b98, type: .u32, source: "fcconfig export, anchor -0x5938 (13.2)"),
    FieldDef(name: "sase_mode_enabled", offset: 0x4b9c, type: .u32, source: "fcconfig export, anchor -0x5938 (13.2)"),
    FieldDef(name: "transport_mode", offset: 0x4ba0, type: .u32, source: "fcconfig export, anchor -0x5938 (13.2)"),
    FieldDef(name: "udp_port", offset: 0x4ba4, type: .u32, source: "fcconfig export, anchor -0x5938 (13.2)"),
    FieldDef(name: "tcp_port", offset: 0x4ba8, type: .u32, source: "fcconfig export, anchor -0x5938 (13.2)"),
    // 0x4bac: hidden field, not exported (13.2): stays zero.
    FieldDef(name: "xauth_enabled", offset: 0x4bb0, type: .u32, source: "disasm: cmpl $0,0x4bb0(%rbx) (11.2, 12.2); anchor of 13"),
    FieldDef(name: "vip_enabled", offset: 0x4bb4, type: .u32, source: "fcconfig export, anchor -0x5938 (13.2)"),
    // 0x4bb8: hidden, probably vip_type (13.2): stays zero.
    FieldDef(name: "mode_cfg_enabled", offset: 0x4bbc, type: .u32, source: "fcconfig export, anchor -0x5938 (13.2)"),
    // remote_net_addr (0x4bcc, 13.3): manual address assignment (ADDR_MODE=manual). OFFSET
    // documented but WITHOUT a confirmed reader in the daemon: it is only written when the profile
    // requests manual mode; mode-config (default) never touches it. Pending live validation (#14).
    FieldDef(name: "remote_net_addr", offset: 0x4bcc, type: .cstr(0x200), source: "13.3: manual address assignment; documented offset, reader not confirmed (pending #14)"),
    // local_id (0x4eac, 13.3): Phase 1 Local ID. READER CONFIRMED (sec. 20.4a: the
    // `srcid "%s"` line of iked.conf is only emitted if this field != empty). Default empty => no srcid.
    FieldDef(name: "local_id", offset: 0x4eac, type: .cstr(0x100), source: "13.3 + 20.4a: read by iked_conf_gen_config_file (srcid); struct 0x4e98"),
    // ipsec_settings (phase 2), 13.3. dh_group, key_life and key_life_kbytes are read by fctctld.
    FieldDef(name: "p2_proposals", offset: 0x4fb0, type: .cstr(0x200), source: "fcconfig export, anchor -0x5938 (13.3)"),
    FieldDef(name: "p2_dh_group", offset: 0x51b0, type: .u32, source: "13.3; read by fctctld (cmpl $0x12/$0x13)"),
    FieldDef(name: "p2_key_life", offset: 0x51d4, type: .u32, source: "13.3; read by fctctld"),
    FieldDef(name: "p2_key_life_kbytes", offset: 0x51d8, type: .u32, source: "13.3; read by fctctld"),
    FieldDef(name: "p2_replay_detection_enabled", offset: 0x51dc, type: .u32, source: "fcconfig export, anchor -0x5938 (13.3)"),
    FieldDef(name: "p2_pfs_enabled", offset: 0x51e0, type: .u32, source: "fcconfig export, anchor -0x5938 (13.3)"),
    FieldDef(name: "vpnname",              offset: 0x71f0, type: .cstr(65),  source: "disasm: leaq 0x71f0(%rbx) + fcconfig schema (11.2)"),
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

// key=value fields read from stdin, one record per NUL (the last NUL is optional).
func readFields() -> [(String, String)] {
    let data = FileHandle.standardInput.readDataToEndOfFile()
    var fields: [(String, String)] = []
    for rec in data.split(separator: 0, omittingEmptySubsequences: true) {
        guard let a = String(data: Data(rec), encoding: .utf8) else { fail("field in stdin is not UTF-8") }
        guard let eq = a.firstIndex(of: "="), eq != a.startIndex else { fail("invalid field in stdin: expected key=value") }
        let key = String(a[..<eq])
        guard key.range(of: "^[a-z_][a-z0-9_]*$", options: .regularExpression) != nil else { fail("invalid key: \(key)") }
        if fields.contains(where: { $0.0 == key }) { fail("duplicate key: \(key)") }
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
            guard i + 1 < args.count, let v = UInt32(args[i + 1]) else { fail("--msgtype needs an integer") }
            msgtype = v; i += 2
        case "--kind":
            guard i + 1 < args.count, let v = UInt32(args[i + 1]) else { fail("--kind needs an integer") }
            kind = v; i += 2
        case "--request-id":
            // non-negative int64 (D3): larger values are rejected, without aborting.
            guard i + 1 < args.count, let v = Int64(args[i + 1]), v >= 0 else { fail("--request-id must be an integer between 0 and 2^63-1") }
            requestId = v; i += 2
        default:
            // Never fields by argument: they would be visible in `ps` (D2).
            fail("invalid argument: \(a.contains("=") ? "key=value fields go over stdin, never by argument" : a)")
        }
    }
    guard let type = msgtype else { fail("missing --msgtype") }
    guard let size = SIZE_BY_MSGTYPE[type] else { fail("msgtype \(type) not supported (1 = connect, 5 = disconnect)") }

    // Zero-filled packet, of the EXACT size of this msgtype.
    var pkt = [UInt8](repeating: 0, count: size)
    var seen = Set<String>()
    for (key, value) in readFields() {
        guard let f = FIELDS.first(where: { $0.name == key }) else {
            fail("unknown field in ipsec_conn_config: \(key)")
        }
        // The DISCONNECT only has 'server': no field may fall outside the packet.
        guard f.offset + fieldSize(f) <= size else { fail("field \(key) does not exist in msgtype \(type)") }
        switch f.type {
        case .cstr(let size):
            let bytes = Array(value.utf8)
            // C-string with terminator: at most size-1 bytes (server's strlcpy).
            guard bytes.count <= size - 1 else { fail("\(key) has \(bytes.count) bytes; maximum \(size - 1)") }
            for (j, b) in bytes.enumerated() { pkt[f.offset + j] = b }
        case .u32:
            guard let v = UInt32(value) else { fail("\(key) must be a 32-bit unsigned integer") }
            putU32(v, at: f.offset, in: &pkt)
        }
        seen.insert(key)
    }
    for r in REQUIRED_BY_MSGTYPE[type]! where !seen.contains(r) { fail("missing field \(r)") }

    let header: [String: UInt32] = [
        "length": UInt32(size),
        "kind": kind,
        "msgtype": type,
        "request_id_lo": UInt32(truncatingIfNeeded: UInt64(requestId)),
        "request_id_hi": UInt32(truncatingIfNeeded: UInt64(requestId) >> 32),
    ]
    for (n, name) in HEADER_SLOTS.enumerated() { putU32(header[name]!, at: n * 4, in: &pkt) }

    // Final guard: a short or inconsistent packet never comes out.
    guard pkt.count == size, Int(getU32(pkt, 0)) == pkt.count, getU32(pkt, 8) == type else {
        fail("packet built with inconsistent size (\(pkt.count) bytes); nothing emitted", 1)
    }
    FileHandle.standardOutput.write(Data(pkt))
}

func jsonString(_ obj: Any) -> String {
    let data = try! JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])
    return String(data: data, encoding: .utf8)!
}

func parse() {
    let msg = [UInt8](FileHandle.standardInput.readDataToEndOfFile())
    guard msg.count >= HEADER_SIZE else { fail("message with fewer than \(HEADER_SIZE) bytes", 1) }
    var header: [String: Any] = [:]
    for (i, name) in HEADER_SLOTS.enumerated() { header[name] = Int(getU32(msg, i * 4)) }
    // Read as UInt64 and returned as an unsigned NSNumber: any value
    // received (up to 2^64-1) is shown, it never aborts (D3).
    let lo = UInt64(getU32(msg, 12)), hi = UInt64(getU32(msg, 16))
    header["request_id"] = NSNumber(value: lo | (hi << 32))
    // It never reads past the end: a packet shorter than its msgtype's
    // minimum is rejected before touching the fields.
    let type = getU32(msg, 8)
    guard let need = SIZE_BY_MSGTYPE[type] else { fail("unknown msgtype \(type); fields not read", 1) }
    guard msg.count >= need else {
        fail("short message: \(msg.count) bytes, msgtype \(type) requires \(need)", 1)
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
            // The PSK (0.12.0) never comes out in clear text, not even in parse (D4).
            if nul > 0 { fields[f.name] = f.name == "preshared_key" ? "<REDACTED>" : String(decoding: slice[0..<nul], as: UTF8.self) }
        case .u32:
            for j in 0..<4 { used[f.offset + j] = true }
            let v = getU32(msg, f.offset)
            if v != 0 { fields[f.name] = Int(v) }
        }
    }
    // Zero-fill: non-zero bytes outside the content of the known fields.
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
// send: real send (sec. 9.0: raw UNIX socket, no WebSocket/nanomsg).
// Reads the packet from stdin, repeats the size guard BEFORE opening the socket
// (exact msgtype size, declared length, kind 0), writes it whole
// and reads the replies: the first with --timeout; with --listen S (0.10.0, sec. 16)
// it keeps reading on the SAME fd until a decisive event, eof, error, S seconds
// since the send or 64 messages / 1 MiB. Output: a one-line JSON, always:
//   reply (first message or null), replies (count), events ("msgtype:code,..."),
//   final_msgtype/final_code/final_event/final_reason/final_detail (the last one),
//   reply_status (ok = stopped at a decisive event | eof | timeout | deadline | limit | error).
// Codes: 0 sent (with or without a reply), 1 guard/write/invalid
// reply, 8 nobody listening (ENOENT/ECONNREFUSED), 9 no permission.
// Each reply: 20-byte header (length, kind, msgtype) + body;
// see describeReply. The p1down/racoon_error reason comes out only as printable
// text (up to 512 characters); the raw body never comes out of here.
// ---------------------------------------------------------------------------
let REPLY_MAX = 0x10000          // one message (racoon_error ~0x1400 B)
let REPLY_MAX_MSGS = 64
let REPLY_MAX_TOTAL = 0x100000   // 1 MiB total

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
        return (Array(buf[0..<got]), "error: " + String(cString: strerror(errno)))
    }
    return (buf, "ok")
}

// Launches `fct-msg hold` with the socket on stdin, in another session (survives the terminal),
// with no other fd, an empty environment and a dataless argv: the process never sees
// secrets. Writes "pid start" to `file` (600, atomic rename) BEFORE returning
// (0.14.7); if it cannot, it terminates the process: one is never left unrecorded.
// INT/TERM/HUP wait until the record is done. Returns the pid, or 0 on failure.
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
    // Default signals and no mask: the `down` SIGTERM must always terminate it.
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

// "pid start", with the start in the format of `LC_ALL=C TZ=UTC0 ps -o lstart=`.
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

// Keeps the socket (stdin) open until fctctld closes it, ends the connection
// (msgtype 6, code 3) or a SIGTERM arrives (`fctvpn down`). It never writes anything.
func hold() -> Never {
    var st = stat()
    guard fstat(0, &st) == 0, (st.st_mode & S_IFMT) == S_IFSOCK else { fail("hold: stdin is not a socket") }
    var tv = timeval(tv_sec: 0, tv_usec: 0)
    setsockopt(0, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    while true {
        let (h, _) = readExactly(0, HEADER_SIZE)
        guard h.count == HEADER_SIZE else { exit(0) }
        let len = Int(getU32(h, 0))
        guard len >= HEADER_SIZE, len <= REPLY_MAX else {
            while readExactly(0, 4096).data.count == 4096 {}   // out of sync: just discard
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
            guard i + 1 < args.count, args[i + 1].hasPrefix("/") else { fail("--hold needs an absolute path") }
            holdFile = args[i + 1]; i += 2
        case "--socket":
            guard i + 1 < args.count else { fail("--socket needs a path") }
            path = args[i + 1]; i += 2
        case "--timeout":
            guard i + 1 < args.count, let v = Int(args[i + 1]), v >= 1, v <= 120 else { fail("--timeout must be an integer between 1 and 120") }
            timeout = v; i += 2
        case "--listen":
            guard i + 1 < args.count, let v = Int(args[i + 1]), v >= 0, v <= 900 else { fail("--listen must be an integer between 0 and 900") }
            listen = v; i += 2
        default:
            fail("invalid argument: \(args[i].contains("=") ? "the fields go over stdin, never by argument" : args[i])")
        }
    }
    guard let sockPath = path, sockPath.hasPrefix("/") else { fail("missing --socket with an absolute path") }

    // Guard at the send point, before any network syscall.
    let pkt = [UInt8](FileHandle.standardInput.readDataToEndOfFile())
    guard pkt.count >= HEADER_SIZE else {
        emit(["sent": false, "error": "guard: packet with \(pkt.count) bytes"], 1)
    }
    let type = getU32(pkt, 8)
    guard let need = SIZE_BY_MSGTYPE[type] else {
        emit(["sent": false, "error": "guard: msgtype \(type) not supported"], 1)
    }
    guard pkt.count == need, Int(getU32(pkt, 0)) == need, getU32(pkt, 4) == 0 else {
        emit(["sent": false, "error": "guard: msgtype \(type) packet with \(pkt.count) bytes (declared \(getU32(pkt, 0)), kind \(getU32(pkt, 4))); requires exactly \(need) and kind 0"], 1)
    }

    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let pathBytes = Array(sockPath.utf8)
    let cap = MemoryLayout.size(ofValue: addr.sun_path)
    guard pathBytes.count < cap else { fail("socket path too long (\(pathBytes.count) bytes)") }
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

    // Replies (sec. 16): fctctld replies on the SAME fd, first with the ACK
    // (msgtype 6, code 1 = "accepted, negotiating") and THEN, asynchronously,
    // with the result (8 p1up, 4 p1down, 6 racoon_error, 3 connection terminated). With
    // --listen 0 only the first message is read (as in 0.9.0); with --listen S it reads
    // in a loop until a decisive event, eof, error, S seconds since the send, or
    // the message/byte limits. Only then close(fd).
    var out: [String: Any] = ["sent": true, "written": written, "msgtype": Int(type)]
    let deadline = Date().addingTimeInterval(Double(listen))
    var replies: [[String: Any]] = []
    var events: [String] = []
    var total = 0
    var endStatus = "ok"
    var exitCode: Int32 = 0
    var tunnelUp = false, phase1Up = false
    func finish() -> Never {
        // 0.14.6 (sec. 36): the tunnel drops ~2 s after the control fd closes. With
        // --hold, the SAME socket passes to a process that only keeps it open.
        if let hf = holdFile, tunnelUp || (phase1Up && endStatus == "deadline") {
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
            if replies.count >= REPLY_MAX_MSGS { endStatus = "limit (\(REPLY_MAX_MSGS) messages)"; break }
            if total >= REPLY_MAX_TOTAL { endStatus = "limit (\(total) bytes)"; break }
            let left = deadline.timeIntervalSinceNow
            if left < 0.05 { endStatus = "deadline"; break }
            var t = timeval(tv_sec: Int(left), tv_usec: Int32((left - Double(Int(left))) * 1e6))
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &t, socklen_t(MemoryLayout<timeval>.size))
        }
        let (hdr, st) = readExactly(fd, HEADER_SIZE)
        if hdr.isEmpty {
            // No (more) messages: eof, or nothing within the timeout/deadline.
            endStatus = (st == "timeout" && !replies.isEmpty) ? "deadline" : st
            break
        }
        // The message has started: the rest comes right after, with the normal timeout.
        var t = timeval(tv_sec: timeout, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &t, socklen_t(MemoryLayout<timeval>.size))
        guard hdr.count == HEADER_SIZE else {
            endStatus = "truncated header (\(hdr.count) bytes, \(st))"; exitCode = 1; break
        }
        let rlen = Int(getU32(hdr, 0))
        var reply: [String: Any] = ["length": rlen, "kind": Int(getU32(hdr, 4)), "msgtype": Int(getU32(hdr, 8))]
        guard rlen >= HEADER_SIZE, rlen <= REPLY_MAX else {
            replies.append(reply); events.append("\(getU32(hdr, 8)):?")
            endStatus = "invalid length (\(rlen))"; exitCode = 1; break
        }
        let (body, bst) = readExactly(fd, rlen - HEADER_SIZE)
        reply["body_bytes"] = body.count
        guard body.count == rlen - HEADER_SIZE else {
            replies.append(reply); events.append("\(getU32(hdr, 8)):?")
            endStatus = "truncated body (\(body.count) of \(rlen - HEADER_SIZE) bytes, \(bst))"; exitCode = 1; break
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

// Printable bytes (0x20-0x7e); the rest become '?'. The raw body never comes out.
func printableString(_ b: ArraySlice<UInt8>, max: Int) -> String {
    let ok = { (c: UInt8) in c >= 0x20 && c < 0x7f }
    return String(decoding: b.prefix(max).map { ok($0) ? $0 : UInt8(ascii: "?") }, as: UTF8.self)
}

// Reason of the events with text (sec. 18.1, security RE): C string starting
// at byte 0x4 of the body (right after the code), NUL-terminated, within
// a 0x400-byte window (p1down: strlcpy; racoon_error: snprintf, capped).
// It is read only up to the first NUL of that window; non-printables become '?'.
let REASON_OFF = 0x4, REASON_WIN = 0x400
func reasonText(_ body: [UInt8], max: Int) -> String? {
    guard body.count > REASON_OFF else { return nil }
    let win = body[REASON_OFF..<min(REASON_OFF + REASON_WIN, body.count)]
    let s = win.prefix(while: { $0 != 0 })
    return s.isEmpty ? nil : printableString(s, max: max)
}

// Describes a reply without ever returning the raw body. Returns true if the
// message is decisive (the negotiation result: stop reading).
// msgtype 6 = ipsec_control reply struct (sec. 16.1), code in the first int32:
//   1 accepted / negotiating (NOT decisive)   8 Phase 1 up (NOT decisive: the fd stays open)
//   2 tunnel up (decisive, 0.14.6)
//   4 Phase 1 down + reason (decisive)      6 racoon_error + reason (decisive)
//   3 connection terminated (clear_ipsec_conn, sec. 19) + reason int32 at byte 4, no text (decisive)
// Other msgtype: as in 0.9.0 (text at the start of the body or int32); decisive
// only if it is a negative code or text (fctctld refused or explained).
let REASON_MAX = 512
func describeReply(_ body: [UInt8], msgtype: UInt32, into reply: inout [String: Any]) -> Bool {
    let printable = { (b: UInt8) in b >= 0x20 && b < 0x7f }
    if msgtype == 6 && body.count >= 4 {
        let code = Int(Int32(bitPattern: getU32(body, 0)))
        reply["code"] = code
        switch code {
        case 1: reply["event"] = "accepted"; return false
        // p1up does NOT close: fctctld may abort if the control fd closes
        // (CEO log, 14/12: activity stopped right after the 0.9.0 close).
        case 8: reply["event"] = "p1up"; return false
        // Seen live right after p1up, with the tunnel up (sec. 36).
        case 2: reply["event"] = "p2up"; return true
        case 4, 6:
            reply["event"] = code == 4 ? "p1down" : "racoon_error"
            if let r = reasonText(body, max: REASON_MAX) { reply["reason"] = r }
            // p1down: extra int32 at byte 0x404 (sub-code; sec. 18.1)
            if code == 4 && body.count >= 0x408 { reply["detail"] = Int(Int32(bitPattern: getU32(body, 0x404))) }
            return true
        case 3:
            reply["event"] = "terminated"
            if body.count >= 8 { reply["detail"] = Int(Int32(bitPattern: getU32(body, 4))) }
            return true
        default:
            reply["event"] = "unknown"; return code < 0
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
// saml (0.14.0, re-fctctld.md sec. 26-28): SSO via the system browser, like
// FortiTray in external-browser mode (flow confirmed live by the chief, sec. 28):
//   1. listens HTTP on 127.0.0.1 (--port; 0 = free port chosen by the system,
//      like FortiTray's HTTPServer.startListeningDynamic);
//   2. POST <base>/saml_login? (application/x-www-form-urlencoded,
//      REDIRECT_PORT=<port>&UID=<the UID read from stdin>) -> HTML with
//      window.location="https://<gateway>/saml?<id>";
//   3. opens that URL (only if it is the same scheme+host as the base) in the
//      system browser (--opener, default /usr/bin/open); the user logs in at the IdP.
//      With --front-after S (0.15.0) it opens in the background (`open -g`) and, without a redirect
//      within S seconds, it warns on stderr and brings the browser to the front (once);
//   4. the gateway redirects the browser to the listener. Real format (0.14.2, seen
//      in the CEO's attempt): ?tokenid=<hex>&username=<email>, used directly.
//      Alternative: ?id=<id> (openfortivpn), and then
//   5. GET <base>/remote/saml/auth_id?id=<id> and extracts the tokenid and the
//      username from the HTML (FortiTray regexes, sec. 26.2 and security response).
//   Requests without a query (favicon, etc.) get a 404 and the wait continues; a query
//   without tokenid or id (or with invalid values) gives code 12.
// Output (stdout): "OK\n<tokenid>\n<username or empty>\n", plus "front\n" if the browser
// had to come to the front; on error, "ERR <text>\n"
// and the exit code. The redirect id and the tokenid NEVER go to argv or
// stderr, and the error text never includes them. Ephemeral HTTP session: no cookies or
// cache (the login stays in the system browser). TLS validated by the system (which
// fetches missing intermediates via AIA); --ca-file adds anchors (e.g. the
// public intermediate the gateway does not send, sec. 26.6) WITHOUT disabling validation
// of the name or the chain. http:// only for 127.0.0.1 (the test mock).
// HTTP redirects only to the same scheme+host.
// Codes: 2 usage, 5 no browser redirect in time, 7 port busy,
// 8 gateway (network, TLS, HTTP != 200, unexpected response), 12 no tokenid or
// invalid value, 13 browser.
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

// redirect id: "safe" URL characters and base64; no control characters or spaces.
func samlIdValid(_ s: String) -> Bool {
    guard !s.isEmpty, s.utf8.count <= SAML_ID_MAX else { return false }
    return s.unicodeScalars.allSatisfy { c in
        (c >= "A" && c <= "Z") || (c >= "a" && c <= "z") || (c >= "0" && c <= "9") || "-._~+/=".unicodeScalars.contains(c)
    }
}

// Strict percent-encoding (only A-Z a-z 0-9 - . _ ~ stay): a '+' does not become a space.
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

// What the gateway redirect brought (0.14.2, sec. 28.7):
//   .token: ?tokenid=<t>&username=<u> directly in the query (the format the real
//           gateway uses: tokenid in hex, username an email); no auth_id step;
//   .id:    ?id=<id> (openfortivpn format): exchanged at auth_id (alternative);
//   .bad:   request with a query but without tokenid or id, or with invalid values.
// The .bad texts never carry the values.
enum SamlRedirect { case token(String, String), id(String), bad(String) }

// Reads an HTTP request from the browser. No query (favicon, etc.) -> 404 and nil (the wait
// continues). The parameters arrive already percent-decoded (URLComponents.queryItems;
// '+' stays '+', as in RFC 3986).
func samlHandle(_ c: Int32) -> SamlRedirect? {
    var chunk = [UInt8](repeating: 0, count: 2048)
    // Graceful close on ALL responses (Connection: close): it waits up to 1 s for
    // the browser to close first, so the TIME_WAIT stays on its side.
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
        samlRespond(c, "405 Method Not Allowed", "<html><body>fctvpn: invalid request</body></html>")
        return nil
    }
    let items = URLComponents(string: "http://127.0.0.1" + parts[1])?.queryItems ?? []
    func q(_ name: String) -> String? { items.first(where: { $0.name == name })?.value }
    // 0.14.7: removes the tokenid from the address (browser history); best effort.
    let clean = "<script>history.replaceState(null,\"\",\"/\")</script>"
    // 0.15.0: tries to close the tab; the browser may refuse (it was not opened by a script).
    let okPage = "<html><body>\(clean)<script>window.close()</script><p>fctvpn: SSO login received. You can close this window.</p></body></html>"
    let badPage = "<html><body>\(clean)<p>fctvpn: the SSO login redirect was not accepted; see the message in the terminal. You can close this window.</p></body></html>"
    if let tok = q("tokenid") {
        guard printableAscii(tok, max: SAML_TOKEN_MAX) else {
            samlRespond(c, "200 OK", badPage)
            return .bad("the redirect tokenid has \(tok.utf8.count) bytes or invalid characters; the password field accepts at most \(SAML_TOKEN_MAX) visible ASCII")
        }
        let user = q("username") ?? ""
        guard user.isEmpty || printableAscii(user, max: SAML_USER_MAX) else {
            samlRespond(c, "200 OK", badPage)
            return .bad("the redirect username is invalid (maximum \(SAML_USER_MAX) visible ASCII)")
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
        return .bad("the gateway redirect brought no tokenid or id (SSO login refused?)")
    }
    samlRespond(c, "404 Not Found", "<html><body>fctvpn: nothing here</body></html>")
    return nil
}

func samlRunOpener(_ opener: String, _ args: [String]) -> String? {   // nil = ran fine
    let p = Process()
    p.executableURL = URL(fileURLWithPath: opener)
    p.arguments = args
    p.standardInput = FileHandle.nullDevice
    p.standardOutput = FileHandle.nullDevice
    p.standardError = FileHandle.nullDevice
    do { try p.run() } catch { return opener }
    p.waitUntilExit()
    return p.terminationStatus == 0 ? nil : "\(opener) exited with \(p.terminationStatus)"
}

func samlOpen(_ opener: String, _ url: String, background: Bool) {
    if let e = samlRunOpener(opener, (background ? ["-g"] : []) + [url]) { samlFail("could not open the browser (\(e))", 13) }
}

// Activates the default browser WITHOUT reopening the URL: a second tab would restart the login.
// Only if that fails does the URL reopen, now at the front. Never fails: the wait continues.
func samlBringToFront(_ opener: String, _ url: String) {
    FileHandle.standardError.write("fctvpn: SSO: a login is required. Complete it in the browser window, which is now coming to the front; fctvpn keeps waiting\n".data(using: .utf8)!)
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

// Is someone listening on 127.0.0.1:port (e.g. FortiTray with the SSO open)?
// With SO_REUSEADDR, BSD would let you bind 127.0.0.1 on top of a listener
// on 0.0.0.0: this probe avoids stealing its redirect. Only for fixed ports.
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

// Opens the listener on 127.0.0.1:port (0 = free port). Returns the fd and the real port.
func samlListen(port: UInt16) -> (fd: Int32, port: UInt16) {
    if port != 0 && samlPortBusy(port) { samlFail("port 127.0.0.1:\(port) is already in use (FortiClient with the SSO open?)", 7) }
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    if fd < 0 { samlFail("socket: \(String(cString: strerror(errno)))", 7) }
    // SO_REUSEADDR: only so that a TIME_WAIT from a previous `fctvpn up` does not block a
    // fixed port (a live listener was already refused by the probe above).
    var one: Int32 = 1
    if port != 0 { setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size)) }
    var a = samlLoopback(port)
    let rc = withUnsafePointer(to: &a) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
    if rc != 0 {
        let e = errno; close(fd)
        samlFail(e == EADDRINUSE ? "port 127.0.0.1:\(port) is already in use (FortiClient with the SSO open?)"
                                 : "could not listen on 127.0.0.1:\(port) (\(String(cString: strerror(e))))", 7)
    }
    guard listen(fd, 8) == 0 else { close(fd); samlFail("listen 127.0.0.1:\(port) failed", 7) }
    var got = sockaddr_in(); var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    let grc = withUnsafeMutablePointer(to: &got) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) }
    }
    guard grc == 0, got.sin_addr.s_addr == inet_addr("127.0.0.1") else { close(fd); samlFail("the listener did not stay on 127.0.0.1", 7) }
    return (fd, UInt16(bigEndian: got.sin_port))
}

func samlAccept(_ fd: Int32, port: UInt16, deadline: Date, frontAt: Date?, front: () -> Void) -> SamlRedirect {
    var frontAt = frontAt
    while true {
        if let f = frontAt, f.timeIntervalSinceNow <= 0 { frontAt = nil; front() }
        let left = deadline.timeIntervalSinceNow
        if left <= 0 { close(fd); samlFail("no browser redirect to 127.0.0.1:\(port) in time (login not completed?)", 5) }
        var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        if poll(&p, 1, Int32(min(left, 1.0) * 1000) + 1) <= 0 { continue }
        let c = accept(fd, nil, nil)
        if c < 0 { continue }
        if let r = samlHandle(c) { close(fd); return r }
    }
}

// Reads the PEM certificates from a file (extra anchors for the gateway TLS).
func samlLoadCerts(_ path: String) -> [SecCertificate] {
    guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { fail("saml: could not read --ca-file") }
    var certs = [SecCertificate]()
    let blocks = text.components(separatedBy: "-----BEGIN CERTIFICATE-----").dropFirst()
    for b in blocks {
        guard let body = b.components(separatedBy: "-----END CERTIFICATE-----").first,
              let der = Data(base64Encoded: body.components(separatedBy: .whitespacesAndNewlines).joined()),
              let c = SecCertificateCreateWithData(nil, der as CFData) else { fail("saml: --ca-file with an invalid PEM certificate") }
        certs.append(c)
    }
    guard !certs.isEmpty, certs.count <= 8 else { fail("saml: --ca-file without PEM certificates (or more than 8)") }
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
    // Without --ca-file: normal system validation. With --ca-file: the same evaluation
    // (SSL policy with the host name), with the file's anchors ADDED to the
    // system's. A chain that does not validate is never accepted.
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

// NSURLErrorDomain TLS errors (-1200...-1206, -2000): the message points to --ca-file.
func samlErrorText(_ e: NSError) -> String {
    if e.domain == NSURLErrorDomain && ((-1206 ... -1200).contains(e.code) || e.code == -2000 || e.code == -999) {
        return "gateway TLS certificate did not validate (\(e.domain) \(e.code)); if the gateway does not send the intermediate, see FORTICLIENT_SAML_CA_FILE"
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
    if sem.wait(timeout: .now() + timeout + 2) == .timedOut { res.error = "no response within \(Int(timeout)) s" }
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
    if let e = r.error { samlFail("the gateway did not respond to \(what) (\(e))", 8) }
    guard r.status == 200 else { samlFail("the gateway responded HTTP \(r.status) to \(what)", 8) }
    guard let d = r.body, !d.isEmpty, d.count <= SAML_BODY_MAX else { samlFail("\(what) response empty or too large", 8) }
    return String(decoding: d, as: UTF8.self)
}

func saml(_ args: [String]) {
    var base = "", port = -1, timeout = 0.0, httpTimeout = 15.0, frontAfter = 0.0, opener = "/usr/bin/open", caFile = ""
    var i = 0
    func val() -> String { i += 1; guard i < args.count else { fail("saml: missing the value of \(args[i - 1])") }; return args[i] }
    while i < args.count {
        switch args[i] {
        case "--base": base = val()
        case "--port": port = Int(val()) ?? -1
        case "--timeout": timeout = Double(Int(val()) ?? 0)
        case "--http-timeout": httpTimeout = Double(Int(val()) ?? 0)
        case "--front-after": frontAfter = Double(Int(val()) ?? -1)
        case "--opener": opener = val()
        case "--ca-file": caFile = val()
        default: fail("saml: unknown option: \(args[i])")
        }
        i += 1
    }
    guard (0...65535).contains(port) else { fail("saml: invalid --port (0 = free port)") }
    guard timeout >= 1, timeout <= 3600, httpTimeout >= 1, httpTimeout <= 120 else { fail("saml: invalid --timeout/--http-timeout") }
    guard frontAfter >= 0, frontAfter <= 60 else { fail("saml: --front-after must be an integer between 0 (opens at the front at once) and 60") }
    guard opener.hasPrefix("/") else { fail("saml: --opener must be an absolute path") }
    // 0.14.4 (sec. 31): the UID links the SSO login to the EAP credential (it also goes in the user,
    // 0x94). It comes over stdin, never over argv, and is required.
    let uid = String(decoding: FileHandle.standardInput.readDataToEndOfFile(), as: UTF8.self)
    guard !uid.isEmpty, (uid.utf8.count <= SAML_USER_MAX && uid.unicodeScalars.allSatisfy { CharacterSet.alphanumerics.contains($0) || "-_.".unicodeScalars.contains($0) } && uid.allSatisfy { $0.isASCII }) else {
        fail("saml: UID missing or invalid in stdin")
    }
    guard caFile.isEmpty || caFile.hasPrefix("/") else { fail("saml: --ca-file must be an absolute path") }
    guard let bu = URL(string: base), let scheme = bu.scheme?.lowercased(), let host = bu.host?.lowercased(), !host.isEmpty,
          bu.path.isEmpty || bu.path == "/", bu.query == nil, bu.user == nil,
          scheme == "https" || (scheme == "http" && host == "127.0.0.1") else {
        fail("saml: --base must be https://host[:port] (http:// only for 127.0.0.1)")
    }
    let anchors = caFile.isEmpty ? [] : samlLoadCerts(caFile)
    let b = base.hasSuffix("/") ? String(base.dropLast()) : base
    let deadline = Date().addingTimeInterval(timeout)

    // 1. Listener first: the real port goes in the POST.
    let (fd, realPort) = samlListen(port: UInt16(port))

    // 2. POST /saml_login? -> window.location with the login URL.
    var post = URLRequest(url: URL(string: b + "/saml_login?")!)
    post.httpMethod = "POST"
    post.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
    post.setValue("text/html", forHTTPHeaderField: "Accept")
    post.setValue(SAML_UA, forHTTPHeaderField: "User-Agent")
    // The UID field ALWAYS goes: without it the gateway closes the connection without a response (0.14.1).
    post.httpBody = ("REDIRECT_PORT=\(realPort)&UID=" + pctEncode(uid)).data(using: .utf8)
    let startHtml = samlHtml(samlFetch(post, timeout: httpTimeout, anchors: anchors), "saml_login")
    guard let loc = firstMatch(SAML_LOCATION_RE, startHtml), let lu = URL(string: loc),
          lu.scheme?.lowercased() == scheme, lu.host?.lowercased() == host, lu.user == nil,
          lu.path == "/saml", loc.utf8.count <= 2048, printableAscii(loc, max: 2048) else {
        close(fd); samlFail("the saml_login response has no window.location to \(scheme)://\(host)/saml (unexpected response)", 8)
    }

    // 3. System browser at the login URL; 4. wait for the redirect.
    samlOpen(opener, loc, background: frontAfter > 0)
    var id: String, shown = ""
    switch samlAccept(fd, port: realPort, deadline: deadline, frontAt: frontAfter > 0 ? Date().addingTimeInterval(frontAfter) : nil,
                      front: { shown = "front\n"; samlBringToFront(opener, loc) }) {
    case .bad(let why): samlFail(why, 12)
    case .token(let token, let user):
        // 5a. Real gateway format (0.14.2): tokenid and username in the redirect itself.
        FileHandle.standardOutput.write(("OK\n" + token + "\n" + user + "\n" + shown).data(using: .utf8)!)
        exit(0)
    case .id(let i): id = i
    }

    // 5b. Alternative (?id=): auth_id -> tokenid and username.
    guard let authURL = URL(string: b + "/remote/saml/auth_id?id=" + pctEncode(id)) else { samlFail("invalid redirect id", 12) }
    id = ""
    var get = URLRequest(url: authURL)
    get.setValue("text/html", forHTTPHeaderField: "Accept")
    get.setValue(SAML_UA, forHTTPHeaderField: "User-Agent")
    let html = samlHtml(samlFetch(get, timeout: httpTimeout, anchors: anchors), "auth_id")
    guard let token = firstMatch(SAML_TOKEN_RE, html) else { samlFail("the auth_id response has no tokenid (SSO login refused or expired?)", 12) }
    guard printableAscii(token, max: SAML_TOKEN_MAX) else {
        samlFail("the tokenid has \(token.utf8.count) bytes or invalid characters; the password field accepts at most \(SAML_TOKEN_MAX) visible ASCII", 12)
    }
    var user = ""
    if let u = firstMatch(SAML_USER_RE, html) {
        guard printableAscii(u, max: SAML_USER_MAX) else { samlFail("the username returned by the SSO is invalid (maximum \(SAML_USER_MAX) visible ASCII)", 12) }
        user = u
    }
    FileHandle.standardOutput.write(("OK\n" + token + "\n" + user + "\n" + shown).data(using: .utf8)!)
    exit(0)
}

let argv = Array(CommandLine.arguments.dropFirst())
guard let cmd = argv.first else { fail("usage: build | parse | layout | send | saml") }
switch cmd {
case "build": build(Array(argv.dropFirst()))
case "parse": parse()
case "layout": layout()
case "send": sendPacket(Array(argv.dropFirst()))
case "hold": hold()
case "saml": saml(Array(argv.dropFirst()))
default: fail("unknown command: \(cmd)")
}


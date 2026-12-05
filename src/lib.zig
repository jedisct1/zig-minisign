const std = @import("std");
const base64 = std.base64;
const crypto = std.crypto;
const fmt = std.fmt;
const heap = std.heap;
const Io = std.Io;
const math = std.math;
const mem = std.mem;
const os = std.os;
const process = std.process;
const unicode = std.unicode;
const Dir = Io.Dir;
const File = Io.File;
const Blake2b256 = crypto.hash.blake2.Blake2b256;
const Blake2b512 = crypto.hash.blake2.Blake2b512;
const Ed25519 = crypto.sign.Ed25519;
const Sha256 = crypto.hash.sha2.Sha256;
const SlhDsa = @import("slh_dsa").SlhDsaSha2_128s;
const Endian = std.builtin.Endian;

const slh_dsa_context = "minisign";

fn isPrintable(s: []const u8) bool {
    const view = unicode.Utf8View.init(s) catch return false;
    var it = view.iterator();
    while (it.nextCodepoint()) |cp| {
        if (cp == '\t') continue;
        if (cp <= 0x1f or (cp >= 0x7f and cp <= 0x9f)) return false;
    }
    return true;
}

fn decodeBase64(dest: []u8, encoded: []const u8) !void {
    const decoder = base64.standard.Decoder;
    if (try decoder.calcSizeForSlice(encoded) != dest.len) {
        return error.InvalidEncoding;
    }
    try decoder.decode(dest, encoded);
}

fn hashFile(hasher: anytype, io: Io, fd: File) !void {
    var buf: [heap.page_size_max]u8 = undefined;
    var reader = fd.reader(io, &buf);
    var hashed = reader.interface.hashed(hasher, &.{});
    _ = hashed.reader.discardRemaining() catch return reader.err.?;
}

pub const Signature = struct {
    arena: heap.ArenaAllocator,
    untrusted_comment: []u8,
    signature_algorithm: [2]u8,
    key_id: [8]u8,
    signature: []u8,
    trusted_comment: []u8,
    /// Not used with SLH-DSA, whose signatures already cover the trusted comment.
    global_signature: ?[64]u8,

    pub fn deinit(self: *Signature) void {
        self.arena.deinit();
    }

    pub const Algorithm = enum { Prehash, Legacy, SlhDsa };

    pub fn algorithm(sig: Signature) !Algorithm {
        if (mem.eql(u8, &sig.signature_algorithm, "SL")) return .SlhDsa;
        if (mem.eql(u8, &sig.signature_algorithm, "ED")) return .Prehash;
        if (mem.eql(u8, &sig.signature_algorithm, "Ed")) return .Legacy;
        return error.UnsupportedAlgorithm;
    }

    pub fn decode(child_allocator: mem.Allocator, lines_str: []const u8) !Signature {
        var arena = heap.ArenaAllocator.init(child_allocator);
        errdefer arena.deinit();
        const allocator = arena.allocator();
        var it = mem.tokenizeScalar(u8, lines_str, '\n');
        const untrusted_comment = try allocator.dupe(u8, mem.trim(u8, it.next() orelse return error.InvalidEncoding, " \t\r\n"));
        const encoded_signature = mem.trim(u8, it.next() orelse return error.InvalidEncoding, " \t\r\n");
        const bin1 = try allocator.alloc(u8, try base64.standard.Decoder.calcSizeForSlice(encoded_signature));
        try base64.standard.Decoder.decode(bin1, encoded_signature);
        const is_slh_dsa = mem.startsWith(u8, bin1, "SL");
        const signature_length: usize = if (is_slh_dsa) SlhDsa.Signature.encoded_length else Ed25519.Signature.encoded_length;
        if (bin1.len != 10 + signature_length) {
            return error.InvalidEncoding;
        }
        const trusted_comment_line = mem.trimEnd(u8, mem.trimStart(u8, it.next() orelse return error.InvalidEncoding, " \t"), "\r");
        if (!mem.startsWith(u8, trusted_comment_line, "trusted comment: ")) {
            return error.InvalidEncoding;
        }
        const trusted_comment_raw = trusted_comment_line["trusted comment: ".len..];
        if (!isPrintable(trusted_comment_raw)) {
            return error.UnprintableCharacters;
        }
        const trusted_comment = try allocator.dupe(u8, trusted_comment_raw);
        var bin2: [64]u8 = undefined;
        if (!is_slh_dsa) {
            try decodeBase64(&bin2, mem.trim(u8, it.next() orelse return error.InvalidEncoding, " \t\r\n"));
        }
        const sig = Signature{
            .arena = arena,
            .untrusted_comment = untrusted_comment,
            .signature_algorithm = bin1[0..2].*,
            .key_id = bin1[2..10].*,
            .signature = bin1[10..],
            .trusted_comment = trusted_comment,
            .global_signature = if (is_slh_dsa) null else bin2,
        };
        return sig;
    }

    const max_file_size = 32768;
    pub const max_untrusted_comment_len = 1002;
    pub const max_trusted_comment_len = 8172;

    pub fn fromFile(allocator: mem.Allocator, path: []const u8, io: Io) !Signature {
        const sig_str = try Dir.cwd().readFileAlloc(io, path, allocator, .limited(max_file_size));
        defer allocator.free(sig_str);
        return Signature.decode(allocator, sig_str);
    }

    pub fn toFile(self: *const Signature, io: Io, path: []const u8, untrusted_comment: []const u8) !void {
        if (mem.findAny(u8, untrusted_comment, "\r\n") != null) {
            return error.UnprintableCharacters;
        }
        if (untrusted_comment.len > max_untrusted_comment_len) return error.CommentTooLong;
        var sig_buf: [10 + SlhDsa.Signature.encoded_length]u8 = undefined;
        const sig_bin = sig_buf[0 .. 10 + self.signature.len];
        @memcpy(sig_bin[0..2], &self.signature_algorithm);
        @memcpy(sig_bin[2..10], &self.key_id);
        @memcpy(sig_bin[10..], self.signature);

        var buf: [max_file_size]u8 = undefined;
        var writer: Io.Writer = .fixed(&buf);
        writer.print("untrusted comment: {s}\n{b64}\ntrusted comment: {s}\n", .{ untrusted_comment, sig_bin, self.trusted_comment }) catch return error.FileTooBig;
        if (self.global_signature) |global_signature| {
            writer.print("{b64}\n", .{&global_signature}) catch return error.FileTooBig;
        }
        try Dir.cwd().writeFile(io, .{ .sub_path = path, .data = writer.buffered() });
    }
};

pub const PublicKey = struct {
    untrusted_comment: ?[]u8 = null,
    signature_algorithm: [2]u8,
    key_id: [8]u8,
    key: [key_length]u8,

    const key_length = 32;
    const key_type = "ssh-ed25519";
    const key_id_prefix = "minisign key ";

    pub fn isSlhDsa(self: PublicKey) bool {
        return mem.eql(u8, &self.signature_algorithm, "SL");
    }

    pub fn decodeFromBase64(str: []const u8) !PublicKey {
        if (str.len != 56) {
            return error.InvalidEncoding;
        }
        var bin: [42]u8 = undefined;
        try decodeBase64(&bin, str);
        const signature_algorithm = bin[0..2];
        if (!mem.eql(u8, signature_algorithm, "SL") and (bin[0] != 0x45 or (bin[1] != 0x64 and bin[1] != 0x44))) {
            return error.UnsupportedAlgorithm;
        }
        const pk = PublicKey{
            .signature_algorithm = signature_algorithm.*,
            .key_id = bin[2..10].*,
            .key = bin[10..42].*,
        };
        return pk;
    }

    pub fn decodeFromSsh(pks: []PublicKey, lines: []const u8) ![]PublicKey {
        var lines_it = mem.tokenizeAny(u8, lines, "\r\n");
        var i: usize = 0;
        while (lines_it.next()) |line| : (i += 1) {
            if (i == pks.len) return error.NoSpaceLeft;
            var pk = PublicKey{ .signature_algorithm = "Ed".*, .key_id = @splat(0), .key = undefined };

            var it = mem.tokenizeScalar(u8, line, ' ');
            const header = it.next() orelse return error.InvalidEncoding;
            if (!mem.eql(u8, key_type, header)) {
                return error.InvalidEncoding;
            }
            const encoded_ssh_key = it.next() orelse return error.InvalidEncoding;
            const pk_len = pk.key.len;
            var ssh_key: [4 + key_type.len + 4 + pk_len]u8 = undefined;
            try decodeBase64(&ssh_key, encoded_ssh_key);
            if (mem.readInt(u32, ssh_key[0..4], Endian.big) != key_type.len or
                !mem.eql(u8, ssh_key[4..][0..key_type.len], key_type) or
                mem.readInt(u32, ssh_key[4 + key_type.len ..][0..4], Endian.big) != pk.key.len)
            {
                return error.InvalidEncoding;
            }
            @memcpy(&pk.key, ssh_key[4 + key_type.len + 4 ..]);

            const rest = mem.trim(u8, it.rest(), " \t\r\n");
            if (mem.startsWith(u8, rest, key_id_prefix) and rest.len > key_id_prefix.len) {
                mem.writeInt(u64, &pk.key_id, try fmt.parseInt(u64, rest[key_id_prefix.len..], 16), Endian.little);
            }
            pks[i] = pk;
        }
        if (i == 0) {
            return error.InvalidEncoding;
        }
        return pks[0..i];
    }

    pub fn decode(pks: []PublicKey, lines_str: []const u8) ![]PublicKey {
        if (mem.startsWith(u8, mem.trimStart(u8, lines_str, "\r\n "), key_type ++ " ")) return decodeFromSsh(pks, lines_str);

        var it = mem.tokenizeAny(u8, lines_str, "\r\n");
        var i: usize = 0;
        while (it.next() != null) : (i += 1) {
            if (i == pks.len) return error.NoSpaceLeft;
            const encoded_key = it.next() orelse return error.InvalidEncoding;
            pks[i] = try decodeFromBase64(mem.trim(u8, encoded_key, " \t"));
            if (pks[i].isSlhDsa() != pks[0].isSlhDsa()) return error.MixedAlgorithms;
        }
        if (i == 0) return error.InvalidEncoding;
        return pks[0..i];
    }

    pub fn fromFile(allocator: mem.Allocator, pks: []PublicKey, path: []const u8, io: Io) ![]PublicKey {
        const pk_str = try Dir.cwd().readFileAlloc(io, path, allocator, .limited(4096));
        defer allocator.free(pk_str);
        return PublicKey.decode(pks, pk_str);
    }

    pub fn verifier(self: *const PublicKey, sig: *const Signature) !Verifier {
        const key_id_len = self.key_id.len;
        const null_key_id: [key_id_len]u8 = @splat(0);
        if (!mem.eql(u8, &null_key_id, &self.key_id) and !mem.eql(u8, &sig.key_id, &self.key_id)) {
            return error.KeyIdMismatch;
        }

        const algorithm = try sig.algorithm();
        if (self.isSlhDsa() != (algorithm == .SlhDsa)) {
            return error.UnsupportedAlgorithm;
        }

        const ed25519_pk = if (algorithm == .SlhDsa) null else try Ed25519.PublicKey.fromBytes(self.key);

        return Verifier{
            .pk = self,
            .sig = sig,
            .format = switch (algorithm) {
                .Prehash => .{ .Prehash = Blake2b512.init(.{}) },
                .Legacy => .{ .Legacy = try Ed25519.Signature.fromBytes(sig.signature[0..64].*).verifier(ed25519_pk.?) },
                .SlhDsa => .{ .SlhDsa = Sha256.init(.{}) },
            },
        };
    }

    pub fn verifyFile(self: PublicKey, allocator: std.mem.Allocator, io: Io, fd: File, sig: Signature, prehash: ?bool) !void {
        var v = try self.verifier(&sig);

        if (prehash) |want_prehashed| {
            if (want_prehashed and v.format == .Legacy) {
                return error.SignatureVerificationFailed;
            }
        }

        try hashFile(&v, io, fd);
        try v.verify(allocator);
    }

    pub fn getSshKeyLength() usize {
        const bin_len = 4 + key_type.len + 4 + key_length;
        const encoded_key_len = base64.standard.Encoder.calcSize(bin_len);

        return key_type.len + 1 + encoded_key_len + 1 + key_id_prefix.len + 16 + 1;
    }

    pub fn getSshKey(pk: PublicKey) ![getSshKeyLength()]u8 {
        var ssh_key: [PublicKey.getSshKeyLength()]u8 = undefined;
        try pk.encodeToSsh(&ssh_key);
        return ssh_key;
    }

    pub fn encodeToSsh(pk: PublicKey, buffer: *[getSshKeyLength()]u8) !void {
        if (pk.isSlhDsa()) return error.UnsupportedAlgorithm;

        var ssh_key: [4 + key_type.len + 4 + key_length]u8 = undefined;
        mem.writeInt(u32, ssh_key[0..4], key_type.len, Endian.big);
        @memcpy(ssh_key[4..][0..key_type.len], key_type);
        mem.writeInt(u32, ssh_key[4 + key_type.len ..][0..4], pk.key.len, Endian.big);
        @memcpy(ssh_key[4 + key_type.len + 4 ..], &pk.key);

        const Base64Encoder = base64.standard.Encoder;
        var encoded_ssh_key: [Base64Encoder.calcSize(ssh_key.len)]u8 = undefined;
        _ = Base64Encoder.encode(&encoded_ssh_key, &ssh_key);

        _ = fmt.bufPrint(buffer, "{s} {s} {s}{X:0>16}\n", .{ key_type, encoded_ssh_key, key_id_prefix, mem.readInt(u64, &pk.key_id, Endian.little) }) catch unreachable;
    }

    pub fn toFile(self: PublicKey, io: Io, path: []const u8) !void {
        var atomic = try Dir.cwd().createFileAtomic(io, path, .{
            .replace = true,
        });
        defer atomic.deinit(io);

        var buf: [256]u8 = undefined;
        var file_writer = atomic.file.writer(io, &buf);
        self.writeTo(&file_writer.interface) catch return file_writer.err.?;
        try atomic.replace(io);
    }

    fn writeTo(self: PublicKey, writer: *Io.Writer) Io.Writer.Error!void {
        const name = if (self.isSlhDsa()) "minisign2" else "minisign";
        try writer.print("untrusted comment: {s} public key {X:0>16}\n", .{ name, mem.readInt(u64, &self.key_id, Endian.little) });

        var bin: [42]u8 = undefined;
        @memcpy(bin[0..2], &self.signature_algorithm);
        @memcpy(bin[2..10], &self.key_id);
        @memcpy(bin[10..42], &self.key);

        const Base64Encoder = base64.standard.Encoder;
        var encoded: [Base64Encoder.calcSize(42)]u8 = undefined;
        _ = Base64Encoder.encode(&encoded, &bin);
        try writer.writeAll(&encoded);
        try writer.writeAll("\n");

        try writer.flush();
    }
};

pub const Verifier = struct {
    pk: *const PublicKey,
    sig: *const Signature,
    format: union(enum) {
        Prehash: Blake2b512,
        Legacy: Ed25519.Verifier,
        SlhDsa: Sha256,
    },

    pub fn update(self: *Verifier, bytes: []const u8) void {
        switch (self.format) {
            .Prehash => |*prehash| prehash.update(bytes),
            .Legacy => |*legacy| legacy.update(bytes),
            .SlhDsa => |*sha256| sha256.update(bytes),
        }
    }

    pub fn verify(self: *Verifier, allocator: std.mem.Allocator) !void {
        switch (self.format) {
            .Prehash => |*prehash| {
                var digest: [64]u8 = undefined;

                prehash.final(&digest);

                try Ed25519.Signature.fromBytes(self.sig.signature[0..64].*).verifyStrict(&digest, try .fromBytes(self.pk.key));
            },
            .Legacy => |*legacy| {
                try legacy.verifyStrict();
            },
            .SlhDsa => |*sha256| {
                const message = try mem.concat(allocator, u8, &.{ &sha256.finalResult(), self.sig.trusted_comment });
                defer allocator.free(message);

                const slh_dsa_sig = SlhDsa.Signature.fromBytes(self.sig.signature[0..SlhDsa.Signature.encoded_length].*);
                return slh_dsa_sig.verifyWithContext(message, .fromBytes(self.pk.key), slh_dsa_context);
            },
        }

        const global_signature = self.sig.global_signature orelse return error.SignatureVerificationFailed;
        const global = try mem.concat(allocator, u8, &.{ self.sig.signature, self.sig.trusted_comment });
        defer allocator.free(global);
        try Ed25519.Signature.fromBytes(global_signature).verifyStrict(global, try .fromBytes(self.pk.key));
    }
};

pub const SecretKey = struct {
    arena: heap.ArenaAllocator,
    untrusted_comment: []u8,
    signature_algorithm: [2]u8,
    kdf_algorithm: [2]u8,
    checksum_algorithm: [2]u8,
    kdf_salt: [32]u8,
    kdf_opslimit: u64,
    kdf_memlimit: u64,
    key_id: [8]u8,
    secret_key: [64]u8,
    checksum: [32]u8,

    pub fn deinit(self: *SecretKey) void {
        crypto.secureZero(u8, &self.secret_key);
        crypto.secureZero(u8, &self.checksum);
        self.arena.deinit();
    }

    pub fn decode(child_allocator: mem.Allocator, lines_str: []const u8) !SecretKey {
        var arena = heap.ArenaAllocator.init(child_allocator);
        errdefer arena.deinit();
        const allocator = arena.allocator();

        var it = mem.tokenizeScalar(u8, lines_str, '\n');
        const untrusted_comment = try allocator.dupe(u8, mem.trim(u8, it.next() orelse return error.InvalidEncoding, " \t\r\n"));

        const encoded_key = mem.trim(u8, it.next() orelse return error.InvalidEncoding, " \t\r\n");

        // The secret key structure is 158 bytes total:
        // 2 (sig_alg) + 2 (kdf_alg) + 2 (chk_alg) + 32 (salt) + 8 (opslimit) + 8 (memlimit) + 8 (keynum) + 64 (sk) + 32 (chk) = 158 bytes
        // The encrypted part is: 8 (keynum) + 64 (sk) + 32 (chk) = 104 bytes
        // Total in file: 2 + 2 + 2 + 32 + 8 + 8 + 104 = 158 bytes
        var bin: [158]u8 = undefined;
        try decodeBase64(&bin, encoded_key);

        const sk = SecretKey{
            .arena = arena,
            .untrusted_comment = untrusted_comment,
            .signature_algorithm = bin[0..2].*,
            .kdf_algorithm = bin[2..4].*,
            .checksum_algorithm = bin[4..6].*,
            .kdf_salt = bin[6..38].*,
            .kdf_opslimit = mem.readInt(u64, bin[38..46], Endian.little),
            .kdf_memlimit = mem.readInt(u64, bin[46..54], Endian.little),
            .key_id = bin[54..62].*,
            .secret_key = bin[62..126].*,
            .checksum = bin[126..158].*,
        };

        const is_slh_dsa = mem.eql(u8, &sk.signature_algorithm, "SL");
        if (!is_slh_dsa and !mem.eql(u8, &sk.signature_algorithm, "Ed")) {
            return error.UnsupportedAlgorithm;
        }
        if (!mem.eql(u8, &sk.checksum_algorithm, "B2")) {
            return error.UnsupportedChecksumAlgorithm;
        }
        if (mem.eql(u8, &sk.kdf_algorithm, "\x00\x00")) {
            // Unencrypted Ed25519 keys made by minisign don't have a checksum
            if (is_slh_dsa and !crypto.timing_safe.eql([32]u8, computeChecksum(&sk.signature_algorithm, &sk.key_id, &sk.secret_key), sk.checksum)) {
                return error.InvalidChecksum;
            }
            try checkKeyPair(&sk.signature_algorithm, &sk.secret_key);
        } else if (!mem.eql(u8, &sk.kdf_algorithm, "Sc")) {
            return error.UnsupportedKdfAlgorithm;
        }

        return sk;
    }

    pub fn fromFile(allocator: mem.Allocator, path: []const u8, io: Io) !SecretKey {
        const sk_str = try Dir.cwd().readFileAlloc(io, path, allocator, .limited(4096));
        defer allocator.free(sk_str);
        return SecretKey.decode(allocator, sk_str);
    }

    fn computeChecksum(signature_algorithm: *const [2]u8, key_id: *const [8]u8, secret_key: *const [64]u8) [32]u8 {
        var hasher = Blake2b256.init(.{});
        hasher.update(signature_algorithm);
        hasher.update(key_id);
        hasher.update(secret_key);
        return hasher.finalResult();
    }

    fn checkKeyPair(signature_algorithm: *const [2]u8, secret_key: *const [64]u8) !void {
        if (!mem.eql(u8, signature_algorithm, "Ed")) return;
        const keypair = try Ed25519.KeyPair.generateDeterministic(secret_key[0..32].*);
        if (!mem.eql(u8, &keypair.secret_key.toBytes(), secret_key)) return error.KeyMismatch;
    }

    fn xorData(self: *SecretKey, stream: []const u8) void {
        var data: [104]u8 = undefined;
        @memcpy(data[0..8], &self.key_id);
        @memcpy(data[8..72], &self.secret_key);
        @memcpy(data[72..104], &self.checksum);

        for (&data, stream) |*byte, key| byte.* ^= key;

        @memcpy(&self.key_id, data[0..8]);
        @memcpy(&self.secret_key, data[8..72]);
        @memcpy(&self.checksum, data[72..104]);
    }

    pub fn decrypt(self: *SecretKey, allocator: mem.Allocator, password: []const u8) !void {
        if (mem.eql(u8, &self.kdf_algorithm, "\x00\x00")) return;
        if (!mem.eql(u8, &self.kdf_algorithm, "Sc")) return error.UnsupportedKdfAlgorithm;

        var stream: [104]u8 = undefined;
        defer crypto.secureZero(u8, &stream);

        const memlimit = math.cast(usize, self.kdf_memlimit) orelse return error.WeakParameters;
        if (memlimit < 1024) return error.WeakParameters;
        const params = crypto.pwhash.scrypt.Params.fromLimits(self.kdf_opslimit, memlimit);
        try crypto.pwhash.scrypt.kdf(allocator, &stream, password, &self.kdf_salt, params);

        var decrypted_key_id = self.key_id;
        var decrypted_secret_key = self.secret_key;
        defer crypto.secureZero(u8, &decrypted_secret_key);
        var decrypted_checksum = self.checksum;

        for (&decrypted_key_id, stream[0..8]) |*byte, key| byte.* ^= key;
        for (&decrypted_secret_key, stream[8..72]) |*byte, key| byte.* ^= key;
        for (&decrypted_checksum, stream[72..104]) |*byte, key| byte.* ^= key;

        // Verify checksum before mutating the stored encrypted fields.
        const computed_checksum = computeChecksum(&self.signature_algorithm, &decrypted_key_id, &decrypted_secret_key);

        if (!crypto.timing_safe.eql([32]u8, computed_checksum, decrypted_checksum)) {
            return error.WrongPassword;
        }
        try checkKeyPair(&self.signature_algorithm, &decrypted_secret_key);

        self.key_id = decrypted_key_id;
        self.secret_key = decrypted_secret_key;
        self.checksum = decrypted_checksum;
        self.kdf_algorithm = "\x00\x00".*;
    }

    pub fn signFile(
        self: *const SecretKey,
        allocator: mem.Allocator,
        io: Io,
        fd: File,
        prehash: bool,
        trusted_comment: []const u8,
    ) !Signature {
        if (!prehash) return error.LegacySigningNotImplemented;
        if (!mem.eql(u8, &self.kdf_algorithm, "\x00\x00")) return error.SecretKeyEncrypted;
        if (!isPrintable(trusted_comment)) return error.UnprintableCharacters;
        if (trusted_comment.len > Signature.max_trusted_comment_len) return error.CommentTooLong;

        if (mem.eql(u8, &self.signature_algorithm, "SL")) {
            var hasher = Sha256.init(.{});
            try hashFile(&hasher, io, fd);
            const message = try mem.concat(allocator, u8, &.{ &hasher.finalResult(), trusted_comment });
            defer allocator.free(message);

            var noise: [SlhDsa.noise_length]u8 = undefined;
            io.random(&noise);
            const keypair = SlhDsa.KeyPair.fromSecretKey(.fromBytes(self.secret_key));
            const sig = try keypair.signWithContext(message, noise, slh_dsa_context);

            var sig_arena = heap.ArenaAllocator.init(allocator);
            errdefer sig_arena.deinit();

            return Signature{
                .untrusted_comment = try sig_arena.allocator().dupe(u8, ""),
                .signature_algorithm = "SL".*,
                .key_id = self.key_id,
                .signature = try sig_arena.allocator().dupe(u8, &sig.bytes),
                .trusted_comment = try sig_arena.allocator().dupe(u8, trusted_comment),
                .global_signature = null,
                .arena = sig_arena, // Keep this last to avoid a leak
            };
        }

        var hasher = Blake2b512.init(.{});
        try hashFile(&hasher, io, fd);
        const message = hasher.finalResult();

        const ed25519_sk = Ed25519.SecretKey{ .bytes = self.secret_key };
        const keypair = Ed25519.KeyPair{
            .public_key = try Ed25519.PublicKey.fromBytes(ed25519_sk.publicKeyBytes()),
            .secret_key = ed25519_sk,
        };

        const sig_bytes = try keypair.sign(&message, null);

        const global_data = try mem.concat(allocator, u8, &.{ &sig_bytes.toBytes(), trusted_comment });
        defer allocator.free(global_data);

        var sig_arena = heap.ArenaAllocator.init(allocator);
        errdefer sig_arena.deinit();

        return Signature{
            .untrusted_comment = try sig_arena.allocator().dupe(u8, ""),
            .signature_algorithm = "ED".*,
            .key_id = self.key_id,
            .signature = try sig_arena.allocator().dupe(u8, &sig_bytes.toBytes()),
            .trusted_comment = try sig_arena.allocator().dupe(u8, trusted_comment),
            .global_signature = (try keypair.sign(global_data, null)).toBytes(),
            .arena = sig_arena, // Keep this last to avoid a leak
        };
    }

    pub fn getPublicKey(self: *const SecretKey) PublicKey {
        const pk_bytes = self.secret_key[32..64];
        return PublicKey{
            .signature_algorithm = self.signature_algorithm,
            .key_id = self.key_id,
            .key = pk_bytes.*,
        };
    }

    pub const Algorithm = enum { SlhDsa, Ed25519 };

    pub fn generate(allocator: mem.Allocator, io: std.Io, algorithm: Algorithm) !SecretKey {
        const sig_alg: [2]u8, const secret_key = switch (algorithm) {
            .SlhDsa => .{ "SL".*, SlhDsa.KeyPair.generate(io).secret_key.bytes },
            .Ed25519 => .{ "Ed".*, Ed25519.KeyPair.generate(io).secret_key.bytes },
        };

        // Generate random key ID
        var key_id: [8]u8 = undefined;
        io.random(&key_id);

        var arena = heap.ArenaAllocator.init(allocator);
        errdefer arena.deinit();

        const name = if (algorithm == .SlhDsa) "minisign2" else "minisign";
        return SecretKey{
            .untrusted_comment = try fmt.allocPrint(arena.allocator(), "untrusted comment: {s} encrypted secret key", .{name}),
            .signature_algorithm = sig_alg,
            .kdf_algorithm = "\x00\x00".*, // Unencrypted by default
            .checksum_algorithm = "B2".*,
            .kdf_salt = @splat(0),
            .kdf_opslimit = 0,
            .kdf_memlimit = 0,
            .key_id = key_id,
            .secret_key = secret_key,
            .checksum = computeChecksum(&sig_alg, &key_id, &secret_key),
            .arena = arena, // Keep this last to avoid a leak
        };
    }

    pub fn encrypt(self: *SecretKey, allocator: mem.Allocator, io: std.Io, password: []const u8) !void {
        if (password.len == 0) return error.EmptyPassword;
        if (!mem.eql(u8, &self.kdf_algorithm, "\x00\x00")) {
            if (mem.eql(u8, &self.kdf_algorithm, "Sc")) return error.AlreadyEncrypted;
            return error.UnsupportedKdfAlgorithm;
        }

        io.random(&self.kdf_salt);
        self.kdf_opslimit = 524288;
        self.kdf_memlimit = 16777216;

        var stream: [104]u8 = undefined;
        defer crypto.secureZero(u8, &stream);

        const params = crypto.pwhash.scrypt.Params.fromLimits(self.kdf_opslimit, @intCast(self.kdf_memlimit));
        try crypto.pwhash.scrypt.kdf(allocator, &stream, password, &self.kdf_salt, params);

        // Keys made by minisign may not have a checksum yet
        self.checksum = computeChecksum(&self.signature_algorithm, &self.key_id, &self.secret_key);
        self.xorData(&stream);
        self.kdf_algorithm = "Sc".*;
    }

    pub fn toFile(self: *const SecretKey, io: Io, path: []const u8) !void {
        const permissions: File.Permissions = if (@hasDecl(File.Permissions, "fromMode"))
            File.Permissions.fromMode(0o600)
        else
            .default_file;
        var atomic = try Dir.cwd().createFileAtomic(io, path, .{
            .permissions = permissions,
            .replace = true,
        });
        defer atomic.deinit(io);

        var buf: [4096]u8 = undefined;
        var file_writer = atomic.file.writer(io, &buf);
        self.writeTo(&file_writer.interface) catch return file_writer.err.?;
        try atomic.replace(io);
    }

    fn writeTo(self: *const SecretKey, writer: *Io.Writer) Io.Writer.Error!void {
        try writer.writeAll(self.untrusted_comment);
        try writer.writeAll("\n");

        var bin: [158]u8 = undefined;
        @memcpy(bin[0..2], &self.signature_algorithm);
        @memcpy(bin[2..4], &self.kdf_algorithm);
        @memcpy(bin[4..6], &self.checksum_algorithm);
        @memcpy(bin[6..38], &self.kdf_salt);
        mem.writeInt(u64, bin[38..46], self.kdf_opslimit, Endian.little);
        mem.writeInt(u64, bin[46..54], self.kdf_memlimit, Endian.little);
        @memcpy(bin[54..62], &self.key_id);
        @memcpy(bin[62..126], &self.secret_key);
        @memcpy(bin[126..158], &self.checksum);

        const Base64Encoder = base64.standard.Encoder;
        var encoded: [Base64Encoder.calcSize(158)]u8 = undefined;
        _ = Base64Encoder.encode(&encoded, &bin);
        try writer.writeAll(&encoded);
        try writer.writeAll("\n");

        try writer.flush();
    }
};

const testing = std.testing;

test "sign and verify a file" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [64]u8 = undefined;
    const sig_path = try fmt.bufPrint(&path_buf, ".zig-cache/tmp/{s}/sig", .{tmp.sub_path});
    const fd = try tmp.dir.createFile(testing.io, "file", .{ .read = true });
    defer fd.close(testing.io);
    try fd.writeStreamingAll(testing.io, "test");

    for ([_]SecretKey.Algorithm{ .SlhDsa, .Ed25519 }) |algorithm| {
        var sk = try SecretKey.generate(testing.allocator, testing.io, algorithm);
        defer sk.deinit();
        const pk = sk.getPublicKey();

        for ([_][]const u8{ "", "comment \t" }) |trusted_comment| {
            var signed = try sk.signFile(testing.allocator, testing.io, fd, true, trusted_comment);
            defer signed.deinit();
            try signed.toFile(testing.io, sig_path, "");

            var sig = try Signature.fromFile(testing.allocator, sig_path, testing.io);
            defer sig.deinit();
            try pk.verifyFile(testing.allocator, testing.io, fd, sig, true);

            sig.trusted_comment = sig.untrusted_comment;
            try testing.expectError(error.SignatureVerificationFailed, pk.verifyFile(testing.allocator, testing.io, fd, sig, true));
        }
    }

    var sk = try SecretKey.generate(testing.allocator, testing.io, .Ed25519);
    defer sk.deinit();
    var signed = try sk.signFile(testing.allocator, testing.io, fd, true, "");
    defer signed.deinit();
    const huge_comment: [Signature.max_file_size]u8 = @splat('a');
    try testing.expectError(error.UnprintableCharacters, signed.toFile(testing.io, sig_path, "bad\ncomment"));
    try testing.expectError(error.CommentTooLong, signed.toFile(testing.io, sig_path, &huge_comment));

    // The signature that was already there must still be readable.
    var previous = try Signature.fromFile(testing.allocator, sig_path, testing.io);
    previous.deinit();

    try testing.expectError(error.UnprintableCharacters, sk.signFile(testing.allocator, testing.io, fd, true, "bad\ncomment"));
    try testing.expectError(error.CommentTooLong, sk.signFile(testing.allocator, testing.io, fd, true, &huge_comment));
    sk.secret_key[32] ^= 1;
    try sk.toFile(testing.io, sig_path);
    try testing.expectError(error.KeyMismatch, SecretKey.fromFile(testing.allocator, sig_path, testing.io));
    sk.kdf_algorithm = "Sc".*;
    try testing.expectError(error.SecretKeyEncrypted, sk.signFile(testing.allocator, testing.io, fd, true, ""));
}

test "SSH encoding" {
    const pk = PublicKey{ .signature_algorithm = "Ed".*, .key_id = .{ 1, 2, 3, 4, 5, 6, 7, 0 }, .key = @splat(1) };
    const ssh_key = try pk.getSshKey();
    var pks: [2]PublicKey = undefined;
    try testing.expectEqualSlices(PublicKey, &.{ pk, pk }, try PublicKey.decode(&pks, &(ssh_key ++ ssh_key)));
    try testing.expectError(error.NoSpaceLeft, PublicKey.decode(pks[0..1], &(ssh_key ++ ssh_key)));

    const pk_without_id = PublicKey{ .signature_algorithm = "Ed".*, .key_id = @splat(0), .key = pk.key };
    const crlf_key = "\r\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB\r\n\r\n";
    try testing.expectEqualSlices(PublicKey, &.{pk_without_id}, try PublicKey.decodeFromSsh(&pks, crlf_key));
}

test "public key file with several keys" {
    const ed25519_keys = "comment\nRWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3\n" ++
        "comment\nRUQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3\n";
    const slh_dsa_key = "comment\r\nU0wBI0VniavN7yAhIiMkJSYnKCkqKywtLi+ZDOYph5KxKIRqjko6aJVM\r\n";
    var pks: [3]PublicKey = undefined;
    try testing.expectEqual(2, (try PublicKey.decode(&pks, ed25519_keys)).len);
    try testing.expectEqual(2, (try PublicKey.decode(&pks, slh_dsa_key ++ slh_dsa_key)).len);
    try testing.expectError(error.MixedAlgorithms, PublicKey.decode(&pks, ed25519_keys ++ slh_dsa_key));
    try testing.expectError(error.NoSpaceLeft, PublicKey.decode(pks[0..1], ed25519_keys));
}

test "change the password of a key made by minisign" {
    var sk = try SecretKey.generate(testing.allocator, testing.io, .Ed25519);
    defer sk.deinit();
    const secret_key = sk.secret_key;
    sk.checksum = @splat(0);
    for ([_][]const u8{ "old", "new" }) |password| {
        try sk.encrypt(testing.allocator, testing.io, password);
        try testing.expectError(error.WrongPassword, sk.decrypt(testing.allocator, "wrong"));
        try sk.decrypt(testing.allocator, password);
        try testing.expectEqual(secret_key, sk.secret_key);
    }

    sk.secret_key[32] ^= 1;
    try sk.encrypt(testing.allocator, testing.io, "new");
    try testing.expectError(error.KeyMismatch, sk.decrypt(testing.allocator, "new"));

    sk.kdf_memlimit = 0;
    try testing.expectError(error.WeakParameters, sk.decrypt(testing.allocator, "new"));
}

test "the algorithms of the key and the signature must match" {
    var sig = try Signature.decode(testing.allocator, @embedFile("testvectors/slh-dsa-sha2-128s.minisig"));
    defer sig.deinit();
    var pk = try PublicKey.decodeFromBase64("U0wBI0VniavN7yAhIiMkJSYnKCkqKywtLi+ZDOYph5KxKIRqjko6aJVM");
    try testing.expectError(error.UnsupportedAlgorithm, pk.getSshKey());

    sig.signature_algorithm = "ED".*;
    try testing.expectError(error.UnsupportedAlgorithm, pk.verifier(&sig));
    sig.signature_algorithm = "SL".*;
    pk.signature_algorithm = "Ed".*;
    try testing.expectError(error.UnsupportedAlgorithm, pk.verifier(&sig));
}

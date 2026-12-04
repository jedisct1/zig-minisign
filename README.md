# Minisign 2 (Zig implementation)

A Zig implementation of [Minisign](https://jedisct1.github.io/minisign/).

`minizign` supports signature verification, signing, and key generation.

## Compilation

Requires [Zig](https://ziglang.org) 0.17.1 or newer.

Compile with:

```sh
zig build -Doptimize=ReleaseSmall
```

for a size-optimized version, or

```sh
zig build -Doptimize=ReleaseFast
```

for a speed-optimized version.

If you only need the `minizign` module as a dependency, pass `-Dno-cli` (or `.@"no-cli" = true` in `b.dependency()`) to skip the command-line tool.
The `clap` dependency is lazy, so it won't be fetched in that case.

## Usage

```text
Usage:
    -h, --help                       Display this help and exit
    -p, --publickey-path <PATH>      Public key path to a file
    -P, --publickey <STRING>         Public key, as a BASE64-encoded string
    -s, --secretkey-path <PATH>      Secret key path to a file
    -l, --legacy                     Accept legacy signatures
    -m, --input <PATH>...            Input file(s)
    -o, --output <PATH>              Output file (signature)
    -q, --quiet                      Quiet mode
    -V, --verify                     Verify
    -S, --sign                       Sign
    -G, --generate                   Generate a new key pair
    -E, --ed25519                    Use Ed25519 instead of SLH-DSA (with -G, -S, -R or -K)
    -R, --recreate                   Recreate public key from secret key
    -K, --change-password            Change secret key password
    -C, --convert                    Convert the given public key to SSH format
    -t, --trusted-comment <STRING>   Trusted comment
    -c, --untrusted-comment <STRING> Untrusted comment
```

## Examples

### Key Generation

Generate a new key pair:

```sh
minizign -G -s minisign2.key -p minisign2.pub
```

This will prompt for a password to encrypt the secret key. Leave empty for an unencrypted key.

New keys use SLH-DSA-SHA2-128s, a conservative signature scheme designed to resist quantum computers and AI models.

If you need compatibility with implementations that don't support the new signature system yet, or an SSH-encoded public key, add `-E` to generate an Ed25519 key pair instead:

```sh
minizign -G -E -s minisign.key -p minisign.pub
```

Existing Ed25519 keys and signatures keep working, and you never have to specify the algorithm to sign or verify a file.

Both kinds of keys can be used side by side, since their default file names are different:

```text
+-------------------+---------------+---------------+-------------------+
| Algorithm         | Secret key    | Public key    | Signature         |
+-------------------+---------------+---------------+-------------------+
| SLH-DSA-SHA2-128s | minisign2.key | minisign2.pub | file.txt.minisig2 |
| Ed25519           | minisign.key  | minisign.pub  | file.txt.minisig  |
+-------------------+---------------+---------------+-------------------+
```

Without `-s`, `minisign2.key` is used if it exists, and `minisign.key` otherwise.
Add `-E` to use `minisign.key` even if you have both, for example to sign a file with each of them:

```sh
minizign -S -m file.txt
minizign -S -E -m file.txt
```

### Signing

Sign a file:

```sh
minizign -S -s minisign2.key -m file.txt
```

This creates `file.txt.minisig2`, or `file.txt.minisig` with an Ed25519 key. You can specify a custom output path with `-o`.

Sign multiple files at once:

```sh
minizign -S -s minisign2.key -m file1.txt -m file2.txt -m file3.txt
```

### Recreate Public Key

If you lose your public key file, you can recreate it from the secret key:

```sh
minizign -R -s minisign2.key -p minisign2.pub
```

### Change Password

Change the password on an existing secret key:

```sh
minizign -K -s minisign2.key
```

This prompts for the current password (if encrypted), then asks for a new password with confirmation. Leave the new password empty to remove encryption.

### Verification

Verify `public-resolvers.md` using `public-resolvers.md.minisig` and the Ed25519 public key file `minisign.pub`:

```sh
minizign -V -p minisign.pub -m public-resolvers.md
```

Verify `public-resolvers.md` by directly providing the public key on the command-line:

```sh
minizign -V -P RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3 -m public-resolvers.md
```

A public key file can contain several keys of the same type, and a signature made with any of them is accepted:

```sh
cat alice.pub bob.pub > keys.pub
minizign -V -p keys.pub -m file.txt
```

## SSH-encoded public keys

`minizign` can encode Ed25519 public keys in SSH format, so that they can be uploaded to GitHub:

```sh
minizign -p minisign.pub -C
```

```text
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHmlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3 minisign key E7620F1842B4E81F
```

GitHub makes public SSH keys available at `https://github.com/<username>.keys`.

SSH-encoded keys can be loaded by `minizign` the same way as native keys, with `-p <key file>`. They will be automatically recognized as such.

## Features

`minizign` supports prehashing (which can be forced if you know this is how the signature was created) and can be cross-compiled to anything that Zig can cross-compile to, including WebAssembly.

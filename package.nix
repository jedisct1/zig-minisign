{
  lib,
  stdenv,
  zig,
  versionCheckHook,
  ...
}:
stdenv.mkDerivation (finalAttrs: {
  pname = "minizign";
  version = "0.2.1";
  src = lib.cleanSource ./.;

  nativeBuildInputs = [ zig ];
  nativeInstallCheckInputs = [ versionCheckHook ];

  zigBuildFlags = [ "-Doptimize=ReleaseFast" ];
  zigDeps = zig.fetchDeps {
    inherit (finalAttrs) pname version src;
    fetchAll = true;
    hash = "sha256-OSzH4Kt5G3WxLKv3MoK6ShHN47hxvCmf9xxFghcV1fY=";
  };

  postConfigure = ''
    # Symlink fetched deps into Zig's global cache
    ln -s ${finalAttrs.zigDeps} $ZIG_GLOBAL_CACHE_DIR/p
  '';

  doInstallCheck = true;

  meta = {
    description = "Minisign 2 (Zig implementation)";
    homepage = "https://github.com/jedisct1/zig-minisign";
    changelog = "https://github.com/jedisct1/zig-minisign/releases/tag/${finalAttrs.version}";
    license = lib.licenses.isc;
    platforms = lib.platforms.unix;
    mainProgram = "minizign";
  };
})

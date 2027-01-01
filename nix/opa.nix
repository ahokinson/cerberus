# Pinned release binary, the same approach as tirith.nix. nixpkgs' own
# open-policy-agent builds from source and its test suite is broken (a
# missing fixture), which used to need a `doCheck = false` override. These
# are the upstream static builds: no build, no tests, no dynamic libraries.
{ lib, stdenvNoCC, fetchurl }:

let
  version = "1.23.3";

  targets = {
    aarch64-darwin = {
      asset = "opa_darwin_arm64_static";
      hash = "sha256-Jbs5AHYAQIjCH1+Oz5n/dfPXUQogghcwHY0Am8fThPE=";
    };
    x86_64-linux = {
      asset = "opa_linux_amd64_static";
      hash = "sha256-658V+jHc72SwvsrnU9vT4n7G/nZBdIYU1Op5A69QvRw=";
    };
    aarch64-linux = {
      asset = "opa_linux_arm64_static";
      hash = "sha256-dOvMh3lnAl7vv2CUNq5iBHDdtqUEVH1Xe3F8VhD8hcU=";
    };
  };

  plat = targets.${stdenvNoCC.hostPlatform.system}
    or (throw "opa: unsupported system ${stdenvNoCC.hostPlatform.system}");
in
stdenvNoCC.mkDerivation {
  pname = "opa";
  inherit version;

  src = fetchurl {
    url = "https://github.com/open-policy-agent/opa/releases/download/v${version}/${plat.asset}";
    hash = plat.hash;
  };

  dontUnpack = true;
  dontConfigure = true;
  dontBuild = true;

  installPhase = ''
    runHook preInstall
    install -Dm755 $src $out/bin/opa
    runHook postInstall
  '';

  meta = {
    description = "general-purpose policy engine; cupcake's Rego evaluator";
    homepage = "https://www.openpolicyagent.org";
    license = lib.licenses.asl20;
    mainProgram = "opa";
    platforms = [ "aarch64-darwin" "x86_64-linux" "aarch64-linux" ];
  };
}

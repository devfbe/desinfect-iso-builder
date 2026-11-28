# capa (Mandiant): identifies capabilities in executables ("writes to the
# registry Run key", "injects into another process" ...). Not in nixpkgs, so we
# package the official standalone release. The rules are embedded in the binary.
{ lib, stdenv, fetchurl, unzip, autoPatchelfHook, zlib }:
stdenv.mkDerivation rec {
  pname = "capa";
  version = "10.0.0";
  src = fetchurl {
    url = "https://github.com/mandiant/capa/releases/download/v${version}/capa-v${version}-linux.zip";
    hash = "sha256-lstRFfSVAkpHiw6fn3f5AnBYFVWJI1+9TFDnOCBV/Mo=";
  };
  nativeBuildInputs = [ unzip autoPatchelfHook ];
  buildInputs = [ zlib stdenv.cc.cc.lib ];
  sourceRoot = ".";
  # PyInstaller one-file binary: the Python payload is appended to the ELF,
  # stripping would cut it off.
  dontStrip = true;
  installPhase = ''
    runHook preInstall
    install -Dm755 capa $out/bin/capa
    runHook postInstall
  '';
  meta = {
    description = "Identify capabilities in executable files";
    homepage = "https://github.com/mandiant/capa";
    license = lib.licenses.asl20;
    platforms = [ "x86_64-linux" ];
    mainProgram = "capa";
  };
}

{ config, lib, pkgs, modulesPath, local, ... }:
# desinfect: live ISO for offline analysis of Windows machines.
#
# Principles:
#   - Nothing is mounted automatically. Windows disks only on request and
#     read-only by default (win-mount / bitlocker-open).
#   - Network: Ethernet via DHCP, Wi-Fi only to your own isolated access point
#     (run.sh on the helper laptop).
#   - SSH with a key only (root), no other service is reachable.
#   - Air-gapped: nothing downloads at runtime. Signatures, rules and tools are
#     baked in at build time.
let
  has = n: local ? ${n} && local.${n} != null && local.${n} != "";
  dirOf' = n: name: builtins.path { path = /. + local.${n}; inherit name; };

  clamavDb = if has "clamavDb" then dirOf' "clamavDb" "clamav-db" else null;
  rulesDir = if has "rulesDir" then dirOf' "rulesDir" "desinfect-rules" else null;

  # Precompile signature-base. Rules that do not compile with plain yara
  # (LOKI/THOR specific) are skipped one by one and listed in skipped.txt.
  yaraExternals = "-d filename=x -d filepath=x -d extension=x -d filetype=x -d owner=x";
  yaraCompiled = if rulesDir == null then null else
    pkgs.runCommand "signature-base-compiled" { nativeBuildInputs = [ pkgs.yara ]; } ''
      mkdir -p $out
      : > index.yar
      for f in ${rulesDir}/signature-base/yara/*.yar; do
        if yarac ${yaraExternals} "$f" /dev/null 2>/dev/null; then
          echo "include \"$f\"" >> index.yar
        else
          echo "$(basename "$f")" >> $out/skipped.txt
        fi
      done
      yarac -w ${yaraExternals} index.yar $out/signature-base.yarc
      grep -c include index.yar > $out/count.txt
    '';

  capa = pkgs.callPackage ./pkgs/capa.nix { };
  # msitools 0.106: the upstream test suite fails in the nixpkgs build sandbox
  # (msibuild tests); the tools themselves work.
  msitools = pkgs.msitools.overrideAttrs (_: { doCheck = false; });

  helper = name: inputs: pkgs.writeShellApplication {
    inherit name;
    runtimeInputs = inputs;
    text = builtins.readFile (./bin + "/${name}.sh");
    # ls for "newest file" and bash -c strings that must not expand here
    excludeShellChecks = [ "SC2012" "SC2016" ];
  };
  common = with pkgs; [ coreutils util-linux gnugrep gawk findutils ];
  stickMount = helper "stick-mount" common;
  menu = helper "desinfect-menu" (common ++ (with pkgs; [ dialog iw iproute2 gnused ]));
  helpers = [
    stickMount
    (helper "win-disks" (common ++ [ pkgs.ntfs3g ]))
    (helper "win-mount" (common ++ [ pkgs.ntfs3g ]))
    (helper "bitlocker-open" (common ++ [ pkgs.dislocker pkgs.ntfs3g ]))
    (helper "desinfect-scan" (common ++ [ pkgs.clamav pkgs.yara pkgs.chainsaw pkgs.gnused ]))
    (helper "sysinfo" (common ++ (with pkgs; [ dmidecode pciutils smartmontools procps gnused ])))
    (helper "win-backup" (common ++ (with pkgs; [ rsync ddrescue ntfs3g ])))
    menu
    (pkgs.writers.writePython3Bin "win-autoruns" {
      libraries = with pkgs.python3Packages; [ dissect-regf defusedxml ];
      flakeIgnore = [ "E501" ];
    } (builtins.readFile ./bin/win-autoruns.py))
    (pkgs.writeShellScriptBin "desinfect-help" ''
      if [ "''${1:-}" = "--tools" ]; then exec ${pkgs.less}/bin/less -R /etc/desinfect/TOOLS.md; fi
      cat /etc/motd
    '')
  ];
in
{
  imports = [
    "${modulesPath}/installer/cd-dvd/iso-image.nix"
    "${modulesPath}/profiles/all-hardware.nix"
  ];

  system.stateVersion = "26.05";
  # The Volatility Software License is listed as "unknown/unfree" in nixpkgs.
  nixpkgs.config.allowUnfreePredicate = pkg: builtins.elem (lib.getName pkg) [ "volatility3" ];
  networking.hostName = "desinfect";
  i18n.defaultLocale = "en_US.UTF-8";
  time.timeZone = local.timezone or "UTC";
  # Windows keeps the hardware clock in local time. If the live system treated
  # it as UTC, an NTP sync (run.sh up --nat) would write UTC back and Windows'
  # clock would be off by the UTC offset afterwards.
  time.hardwareClockInLocalTime = true;
  console = {
    keyMap = local.keymap or "us";
    earlySetup = true;
    packages = [ pkgs.terminus_font ];
    font = "ter-v20b";
  };

  # tty1 belongs to the menu (instead of a login), tty2-6 are root shells.
  systemd.services."getty@tty1".enable = false;
  systemd.services."autovt@tty1".enable = false;
  systemd.services.desinfect-menu = {
    description = "desinfect menu on tty1";
    wantedBy = [ "multi-user.target" ];
    after = [ "systemd-user-sessions.service" "stick-mount.service" ];
    conflicts = [ "getty@tty1.service" ];
    environment = { TERM = "linux"; LANG = "en_US.UTF-8"; HOME = "/root"; };
    path = [ "/run/current-system/sw" ];
    serviceConfig = {
      ExecStart = "${menu}/bin/desinfect-menu";
      StandardInput = "tty";
      StandardOutput = "tty";
      StandardError = "journal";
      TTYPath = "/dev/tty1";
      TTYReset = true;
      TTYVHangup = true;
      Restart = "always";
      RestartSec = 1;
    };
  };

  isoImage = {
    makeEfiBootable = true;
    makeUsbBootable = true;
    prependToMenuLabel = "desinfect · built on ";
    appendToMenuLabel = "";
    volumeID = "DESINFECT-LIVE";
    squashfsCompression = "zstd -Xcompression-level 6";
  };
  image.baseName = lib.mkForce "desinfect-live";

  # Recent kernel for recent laptops, firmware for as many Wi-Fi cards as possible.
  boot.kernelPackages = pkgs.linuxPackages_latest;
  hardware.enableRedistributableFirmware = true;
  hardware.cpu.intel.updateMicrocode = true;
  hardware.cpu.amd.updateMicrocode = true;
  boot.supportedFilesystems = { ntfs = true; exfat = true; zfs = lib.mkForce false; };
  boot.kernelParams = [ "consoleblank=0" ];

  # --- Network ----------------------------------------------------------------
  networking.useDHCP = true;
  networking.wireless = {
    enable = has "wifiSsid";
    networks = lib.optionalAttrs (has "wifiSsid") {
      ${local.wifiSsid}.psk = local.wifiPsk;
    };
  };
  networking.firewall.allowedTCPPorts = lib.optional (has "sshPubkey") 22;

  services.openssh = {
    enable = has "sshPubkey";
    settings = {
      PermitRootLogin = "prohibit-password";
      PasswordAuthentication = false;
      KbdInteractiveAuthentication = false;
    };
  };
  users.users.root = {
    initialHashedPassword = "";
    openssh.authorizedKeys.keys = lib.optional (has "sshPubkey") local.sshPubkey;
  };
  services.getty.autologinUser = "root";
  services.getty.helpLine = lib.mkForce ''

    desinfect live · IP: \4 · commands: desinfect-help · tools: desinfect-help --tools
  '';

  # Stick data partition (Ventoy, label DESINFECT) read-only at /run/stick.
  # The Windows helpers put BitLocker keys and logs there.
  systemd.services.stick-mount = {
    wantedBy = [ "multi-user.target" ];
    after = [ "systemd-udev-settle.service" "local-fs.target" ];
    serviceConfig = { Type = "oneshot"; RemainAfterExit = true; ExecStart = "-${stickMount}/bin/stick-mount"; };
  };

  environment.etc = lib.mkMerge [
    { "desinfect/dialogrc".source = ./dialogrc; }
    { "desinfect/TOOLS.md".source = ./TOOLS.md; }
    (lib.mkIf (clamavDb != null) { "desinfect/clamav-db".source = clamavDb; })
    (lib.mkIf (rulesDir != null) { "desinfect/rules".source = rulesDir; })
    (lib.mkIf (yaraCompiled != null) { "desinfect/yara".source = yaraCompiled; })
    { "desinfect/build-info".text = ''
        built=${local.builtAt or "unknown"}
        clamav-db=${if clamavDb != null then "yes" else "no"}
        rules=${if rulesDir != null then "yes" else "no"}
        wifi=${if has "wifiSsid" then local.wifiSsid else "no"}
        ssh=${if has "sshPubkey" then "yes" else "no"}
        keymap=${local.keymap or "us"}
        timezone=${local.timezone or "UTC"}
      '';
    }
  ];

  users.motd = ''

     ▓▓ desinfect live ▓▓   offline analysis of Windows machines

     win-disks             list disks/partitions, detect BitLocker and hibernation
     bitlocker-open [--rw] unlock BitLocker (keys from the stick or typed in), mount to /mnt/win
     win-mount [--rw]      mount unencrypted NTFS partitions to /mnt/win
     desinfect-scan        ClamAV + YARA (signature-base) + Chainsaw/Sigma -> /root/reports
     win-autoruns          autostarts, tasks, services, browsers (push, extensions) offline
     win-backup            back up user data or image a disk
     sysinfo               hardware, Secure Boot, TPM, SMART, battery
     desinfect-menu        the menu (runs on tty1, Alt+F1)
     stick-mount           mount the stick to /run/stick (done automatically at boot)

     All analysis tools with examples: desinfect-help --tools  (/etc/desinfect/TOOLS.md)
     Default is READ-ONLY. Writing only on purpose with --rw.
     Build info: /etc/desinfect/build-info
  '';

  environment.systemPackages = helpers ++ [ capa msitools ] ++ (with pkgs; [
    # Scanners and rules
    clamav yara yara-x chainsaw yargen
    # Disks, file systems, encryption
    dislocker ntfs3g exfatprogs e2fsprogs dosfstools cryptsetup parted gptfdisk smartmontools nvme-cli hdparm
    ddrescue testdisk sleuthkit libewf qemu-utils
    # Windows artefacts
    chntpw hivex regripper evtx sqlite
    # Forensics and carving
    bulk_extractor foremost scalpel volatility3 binwalk exiftool ssdeep ent
    # Executables: PE, .NET, signatures, strings
    flare-floss osslsigncode ilspycmd pev
    # Installers and archives
    innoextract cabextract unshield p7zip unzip zstd
    # Reverse engineering
    radare2 rizin ghidra upx detect-it-easy binutils file hexyl
    # Network captures (traffic of the patient on the access point)
    tcpdump wireshark-cli
    # Hashing
    hashdeep b3sum
    (python3.withPackages (ps: with ps; [
      pefile yara-python oletools dissect
      lief capstone dnfile msoffcrypto-tool plyvel tlsh pycryptodome vivisect pdfminer-six unicorn ppdeep
    ]))
    # Everyday tools
    tmux htop btop ripgrep fd jq yq-go lnav tree less vim rsync pv lsof pciutils usbutils iw wirelesstools
    curl wget openssl
  ]);

  # Ghidra and friends need room in /tmp; generous RAM overlay.
  boot.tmp.useTmpfs = true;
}

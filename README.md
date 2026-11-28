<div align="center">

# 🧹 desinfect-iso-builder

**Build a bootable USB stick for examining and cleaning up an infected Windows machine, offline.**<br>
A NixOS live system with the usual malware analysis tools, read-only access to the Windows disk
(BitLocker included), and an isolated Wi-Fi link so you, or an AI agent, can work on it over SSH.

[![NixOS 26.05](https://img.shields.io/badge/NixOS-26.05-5277C3?logo=nixos&logoColor=white)](https://nixos.org)
[![built with nix](https://img.shields.io/badge/built_with-nix_flakes-7EBAE4?logo=snowflake&logoColor=white)](flake.nix)
[![arch](https://img.shields.io/badge/arch-x86__64-informational)](#requirements)
[![boot](https://img.shields.io/badge/boot-UEFI_%7C_Secure_Boot_%7C_legacy-blueviolet)](#how-it-works)
[![network](https://img.shields.io/badge/network-isolated-critical)](#safety)
[![disks](https://img.shields.io/badge/Windows_disk-read--only-success)](#safety)
[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)

</div>

---

## What you get

- **A live ISO** (`./build-iso.sh`) with ClamAV, YARA (signature-base), Chainsaw/Sigma, capa, floss,
  osslsigncode, dissect.target, Volatility 3, Ghidra, radare2/rizin, installer unpackers and more,
  see [iso/TOOLS.md](iso/TOOLS.md). Signatures and rules are baked in at build time, so the
  ISO works **air-gapped**.
- **A Ventoy stick** (`./prepare-stick.sh`) that boots the ISO (Secure Boot works) and carries
  small Windows helpers plus offline cleanup tools (AdwCleaner, KVRT, Autoruns, Defender signatures)
  and the Kaspersky Rescue Disk as a second opinion.
- **An isolated access point** on your laptop (`./run.sh up`): the patient gets Wi-Fi to your
  laptop and nothing else, not your LAN, not your VPN, by default not even the internet.

## Quick start

```sh
git clone https://github.com/devfbe/desinfect-iso-builder && cd desinfect-iso-builder
./build-iso.sh                 # first run creates config.env (random Wi-Fi password), then builds
./prepare-stick.sh --list      # find your USB stick
./prepare-stick.sh /dev/sdX    # ERASES the stick: Ventoy + ISO + Windows helpers
./run.sh up                    # isolated AP on this laptop (./run.sh up --5g is ~4x faster)
```

On the patient:

1. Still in Windows: run `BITLOCKER-KEY.cmd` from the stick. It saves the BitLocker recovery key to
   the stick and shuts Windows down fully.
2. Boot from the stick (often F9/F12; with Secure Boot, enroll Ventoy's key once, see below).
3. The live system joins your access point; the menu on screen shows its IP and status.
4. `ssh root@<ip>` from your laptop, then `bitlocker-open` (or `win-mount`), `win-autoruns`,
   `desinfect-scan`. Everything is read-only unless you pass `--rw`.

Optional, while Windows is running: `ENABLE-SSH.cmd` gives you a temporary SSH login on Windows
itself (key only, firewall limited to the AP network). `DISABLE-SSH.cmd` removes all of it again.

## Requirements

- Linux with [Nix](https://nixos.org/download) and flakes enabled
  (`experimental-features = nix-command flakes`), about 15 GB free in `/nix/store`.
- For `run.sh`: NetworkManager, nftables, and a Wi-Fi card with AP mode
  (`./run.sh interfaces` tells you). Most Intel cards can do 2.4 GHz and channel 149 on 5 GHz.
- A USB stick of 8 GB or more. It will be erased.
- `sudo` for writing the stick and for the access point.

## How it works

```
 helper laptop                                  patient (Windows laptop)
 ┌──────────────────────────┐   Wi-Fi (WPA2)    ┌────────────────────────────────┐
 │ ./run.sh up              │◄─────────────────►│ boots desinfect live from USB  │
 │  AP 10.77.0.1, DHCP      │   SSH (key only)  │  Windows disk: read-only       │
 │  nftables: no LAN, no    │                   │  /mnt/win/<partition>          │
 │  VPN, no internet*       │                   │  reports: /root/reports        │
 └──────────────────────────┘                   └────────────────────────────────┘
  * ./run.sh up --nat allows public internet only (never private networks)
```

`config.env` holds the shared settings: Wi-Fi name and password, AP network, your SSH public key,
the Windows user name for ENABLE-SSH, keyboard layout and timezone of the live system.
`build-iso.sh` bakes them into the ISO, `prepare-stick.sh` into the Windows helpers, `run.sh`
uses them for the access point. All three print what they detected, what they chose and how to
change it.

**Secure Boot:** on first boot Ventoy shows a blue "Verification failed" screen. Choose
*Enroll key from disk*, then `VTOYEFI` → `ENROLL_THIS_KEY_IN_MOKMANAGER.cer`, confirm and reboot.
This adds Ventoy's key to the machine's MOK list (removable later with `mokutil --delete`).

## Safety

- **Read-only by default.** Windows partitions are mounted read-only; writing needs an explicit
  `--rw`. Nothing is mounted automatically except the stick itself, also read-only.
- **The stick is checked.** Only one exFAT partition labelled `DESINFECT` on a USB disk is
  trusted (a partition with that label on the Windows disk is ignored).
- **No route to your network.** The access point has its own nftables table that drops
  everything from the patient except DHCP. IPv6 is off.
- **Untrusted data stays data.** `win-autoruns` escapes control characters from the registry
  and from tasks; reports say that names and values come from the examined system.
- **Windows helpers clean up after themselves** and refuse to trust folders a normal user could
  have prepared (junctions, foreign-writable `ProgramData\ssh`).
- **Do not share your built ISO.** It contains your Wi-Fi password and lets your SSH key log in.
  `./build-iso.sh --generic` builds one without credentials and signatures.

## Working with an AI agent

The live system is meant to be driven over SSH, by you or by an agent such as Claude Code running
on your laptop. [iso/TOOLS.md](iso/TOOLS.md) (also `/etc/desinfect/TOOLS.md` and
`desinfect-help --tools` on the stick) lists every tool with a typical call, so an agent without
internet knows what is there. Reports land in `/root/reports` as text and JSON.

## Files

| Path | What |
|---|---|
| `build-iso.sh` | fetch signatures and rules, build the ISO |
| `prepare-stick.sh` | Ventoy stick with ISO, Windows helpers and offline tools; `--update` only writes changes |
| `run.sh` | isolated access point: `up [--nat] [--5g]`, `down`, `status`, `interfaces` |
| `iso/desinfect.nix` | the live system |
| `iso/bin/` | live helpers: `win-disks`, `bitlocker-open`, `win-mount`, `desinfect-scan`, `win-autoruns`, `win-backup`, `sysinfo`, menu |
| `windows/` | `BITLOCKER-KEY`, `ENABLE-SSH`, `DISABLE-SSH` (PowerShell + launchers) |
| `tests/` | `run-tests.sh` (no root needed), `check-tools.sh` (every tool really in the ISO) |

## Not included

- No automatic cleanup. The tools find and explain; deleting stays a human decision.
- No execution of the suspect's programs (no sandbox, no emulation).
- No GUI. Everything is console and SSH.

## License

[MIT](LICENSE). The bundled third-party tools keep their own licenses; AdwCleaner, KVRT and the
Sysinternals tools are downloaded from their vendors when you prepare the stick and are not part
of this repository.

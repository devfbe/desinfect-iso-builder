# desinfect live: tool index

Everything listed here is installed in the ISO and works without internet.
Written for a human or an AI agent working over SSH. Windows partitions are
mounted read-only under `/mnt/win/<partition>` (see `bitlocker-open`, `win-mount`),
reports go to `/root/reports`. Never execute files from the suspect disk.

Format: `command`: what it is for, then a typical invocation.

## desinfect helpers

- `win-disks`: disks, partitions, BitLocker, hibernation state. `win-disks`
- `bitlocker-open`: unlock BitLocker with keys from the stick or typed in, mount read-only. `bitlocker-open [--rw] [/dev/nvme0n1p3]`
- `win-mount`: mount unencrypted NTFS read-only. `win-mount [--rw]`
- `desinfect-scan`: ClamAV + YARA + Chainsaw/Sigma. `desinfect-scan` (hotspots) or `desinfect-scan --full` (clamd, all threads)
- `win-autoruns`: offline autostarts, tasks, services, browser extensions and push permissions. `win-autoruns /mnt/win/nvme0n1p3`
- `win-backup`: copy user data or image a disk. `win-backup`
- `sysinfo`: hardware, Secure Boot, TPM, SMART, battery. `sysinfo`
- `stick-mount`: mount the DESINFECT stick read-only at `/run/stick`. `stick-mount`

## Malware scanning

- `clamscan`: ClamAV, signatures from build time in `/etc/desinfect/clamav-db`. `clamscan -d /etc/desinfect/clamav-db -r -i --detect-pua=yes DIR`
- `clamdscan`: client for clamd (used by `desinfect-scan --full`). `clamdscan --multiscan --fdpass DIR`
- `yara`: YARA, compiled signature-base in `/etc/desinfect/yara/signature-base.yarc`. `yara -C -r -w /etc/desinfect/yara/signature-base.yarc DIR` (one target per call)
- `yr`: YARA-X, faster rewrite of YARA. `yr scan RULES.yar FILE`
- `chainsaw`: Sigma rules on Windows event logs, rules in `/etc/desinfect/rules`. `chainsaw hunt LOGDIR -s /etc/desinfect/rules/sigma/rules --mapping /etc/desinfect/rules/chainsaw/mappings/sigma-event-logs-all.yml`
- `capa`: which capabilities an executable has (persistence, injection, crypto ...). `capa FILE.exe`
- `floss`: deobfuscated and stack strings from PE files. `floss FILE.exe`

## PE, .NET and signatures

- `osslsigncode`: verify Authenticode signatures (signer, chain, timestamp). `osslsigncode verify -in FILE.exe`
- `ilspycmd`: decompile .NET assemblies to C#. `ilspycmd FILE.dll -o OUTDIR`
- `readpe`: PE headers, sections, imports (pev). `readpe -A FILE.exe`
- `pescan`: PE anomalies and packer hints (pev). `pescan FILE.exe`
- `pestr`: strings with section offsets (pev). `pestr FILE.exe`
- `diec`: Detect It Easy, compiler/packer/installer detection. `diec FILE.exe`
- `upx`: unpack UPX-packed files (into a copy). `upx -d -o OUT.exe FILE.exe`
- `objdump`: disassembly and headers (binutils). `objdump -x FILE.exe`
- `strings`: plain strings (binutils). `strings -a -el FILE.exe`
- `file`: file type by content. `file FILE`
- `hexyl`: hex viewer. `hexyl -n 512 FILE`

## Installers and archives

- `msiextract`: unpack MSI packages (msitools). `msiextract -C OUTDIR FILE.msi`
- `msiinfo`: tables and streams of an MSI (msitools). `msiinfo export FILE.msi CustomAction`
- `innoextract`: unpack Inno Setup installers. `innoextract -e -d OUTDIR setup.exe`
- `cabextract`: unpack CAB files. `cabextract -d OUTDIR FILE.cab`
- `unshield`: unpack InstallShield cabinets. `unshield -d OUTDIR x data1.cab`
- `7z`: almost any archive, NSIS installers too. `7z x -oOUTDIR FILE`
- `unzip`: ZIP. `unzip -l FILE.zip`
- `zstd`: Zstandard. `zstd -d FILE.zst`

## Windows artefacts

- `target-query`: dissect.target, query a mounted Windows (prefetch, runkeys, services, browser history ...). `target-query -f prefetch /mnt/win/nvme0n1p3 | rdump -J`
- `target-shell`: interactive shell on a target. `target-shell /mnt/win/nvme0n1p3`
- `rdump`: convert dissect records (JSON, CSV). `rdump -J`
- `hivexsh`: browse registry hives. `hivexsh /mnt/win/X/Windows/System32/config/SOFTWARE`
- `hivexregedit`: export hives as .reg text. `hivexregedit --export HIVE '\'`
- `chntpw`: inspect SAM (users), offline password reset only with --rw. `chntpw -l SAM`
- `regripper`: RegRipper plugins on hives. `regripper -r NTUSER.DAT -a`
- `evtx_dump`: Windows event logs (.evtx) as JSON or XML. `evtx_dump -o jsonl FILE.evtx`
- `sqlite3`: browser databases (History, Web Data, Cookies). `sqlite3 -readonly 'Web Data' 'select short_name,url from keywords'`
- `python3`: with plyvel (LevelDB, e.g. browser `Local Extension Settings`), pefile, lief, dnfile, oletools, dissect, yara, capstone, unicorn, vivisect, pdfminer, msoffcrypto, tlsh, ppdeep, pycryptodome. `python3 -c 'import plyvel'`
- `olevba`: macros in Office files (oletools). `olevba FILE.docm`
- `oleid`: risk indicators of Office files (oletools). `oleid FILE.doc`

## Memory, disk and carving

- `vol`: Volatility 3 for memory images (hiberfil.sys after conversion, crash dumps). `vol -f MEM.raw windows.pslist`
- `fls`: list files incl. deleted (sleuthkit). `fls -r -p IMAGE`
- `mmls`: partition layout (sleuthkit). `mmls IMAGE`
- `ewfmount`: mount E01 images (libewf). `ewfmount IMAGE.E01 /mnt/ewf`
- `qemu-img`: convert VM disk images. `qemu-img convert -O raw IN.vhdx OUT.raw`
- `bulk_extractor`: URLs, e-mails, keys from raw data. `bulk_extractor -o OUTDIR IMAGE`
- `foremost`: carving by file headers. `foremost -i IMAGE -o OUTDIR`
- `scalpel`: carving with a config. `scalpel -o OUTDIR IMAGE`
- `photorec`: carving, interactive (testdisk). `photorec IMAGE`
- `testdisk`: repair partition tables, interactive. `testdisk IMAGE`
- `binwalk`: embedded files and firmware. `binwalk -e FILE`
- `exiftool`: metadata of documents and images. `exiftool FILE`
- `ddrescue`: image failing disks. `ddrescue /dev/sdX IMAGE MAPFILE`
- `smartctl`: disk health. `smartctl -a /dev/nvme0`

## Reverse engineering

- `r2`: radare2. `r2 -A FILE.exe`
- `rizin`: rizin. `rizin -A FILE.exe`
- `ghidra-analyzeHeadless`: Ghidra without GUI. `ghidra-analyzeHeadless /tmp/proj p -import FILE.exe -postScript ...`

## Network

- `tcpdump`: capture the patient's traffic on the access point (run on the live system or the helper laptop). `tcpdump -i wlan0 -w /root/reports/cap.pcap`
- `tshark`: analyse captures. `tshark -r cap.pcap -q -z conv,ip`

## Hashing and similarity

- `sha256sum`: hashes for reports and evidence. `sha256sum FILE`
- `hashdeep`: recursive hash lists and audits. `hashdeep -r -c sha256 DIR`
- `b3sum`: BLAKE3, fast. `b3sum FILE`
- `ssdeep`: fuzzy hashes. `ssdeep -r DIR`
- `ent`: entropy (packed or encrypted data). `ent FILE`

## Everyday

- `jq`: JSON. `jq . FILE.json`
- `yq`: YAML. `yq . FILE.yml`
- `lnav`: log viewer. `lnav /root/reports`
- `rg`: ripgrep, fast search. `rg -i -l "coupon|deals" /mnt/win/X/Users`
- `fd`: find files. `fd -e exe . /mnt/win/X/Users`
- `tmux`: keep long scans running across SSH disconnects. `tmux new -s scan`

## Deliberately not included

- GUI tools (Cutter, ImHex): the ISO has no desktop.
- Network IDS (Zeek, Suricata): out of scope for a rescue system.
- Dynamic analysis or emulation (speakeasy, wine): a rescue system must not run the suspect's binaries.
- plaso, de4dot, dnSpy: not available in nixpkgs.

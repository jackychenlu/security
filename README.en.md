<div align="center">

<h1>security 🛡️</h1>

<p align="center">
  <img src="https://img.shields.io/badge/scanner-Aegis%2C%20Rust-b7410e?style=for-the-badge" alt="scanner: Aegis, Rust">
  <img src="https://img.shields.io/badge/system-Windows-0078d4?style=for-the-badge" alt="system: Windows">
  <img src="https://img.shields.io/badge/rules-YARA%20%C2%B7%20IOC%20%C2%B7%20behaviour-b3261e?style=for-the-badge" alt="rules: YARA · IOC · behaviour">
  <img src="https://img.shields.io/badge/malware%20samples-none%20included-2c7a4b?style=for-the-badge" alt="malware samples: none included">
  <img src="https://img.shields.io/badge/license-MIT-30363d?style=for-the-badge" alt="license: MIT">
</p>

<h3>English | <a href="README.md">繁體中文</a></h3>

<b>Threat intelligence, detection rules and triage steps</b> for building antivirus tools,<br>
plus a Windows scanner that reads those rules directly.

</div>

```mermaid
flowchart LR
    A["Real infection cases"] --> B["Analysis<br>attack chain, timeline"]
    B --> C["IOCs<br>hashes, paths, tasks"]
    B --> D["YARA rules"]
    B --> E["Behaviour rules"]
    B --> F["Triage steps<br>false positive allowlist"]
    C --> G["Aegis scanner"]
    D --> G
    E --> G
    F --> G
    G --> H["Quarantine, can be restored"]
```

Everything here comes from analysing real infections. The case files have had personally identifying information removed. Indicators for malicious infrastructure are kept, each with a confidence level.

The case files and other documents, and the scanner's own output, are in Traditional Chinese.

> [!CAUTION]
> The domains and IPs in the IOCs are malicious infrastructure. They are for matching only. **Do not connect to them.** This repo contains no malware samples, and please don't obtain, run or share real ones.

## Features 🎯

- [x] **Case studies**: attack chain, timeline, ATT&CK mapping and removal steps
- [x] **Machine-readable IOCs**: hashes, paths, path patterns, scheduled tasks and network
- [x] **Behaviour rules**, each with its source case, signal strength and known false positives
- [x] **Read-only scan**: look at the list first, then decide whether to clean
- [x] **Quarantine, not deletion**: files, scheduled tasks and Run keys can all be restored
- [x] **Driver checks** against LOLDrivers for vulnerable or malicious drivers
- [x] **Defender checks**: whether the core protections are on. It only reads and never changes them
- [x] **Command line and graphical interface**

## What's in the repo 📁

| Path | Contents |
|---|---|
| [`docs/case-studies/`](docs/case-studies/) | Individual malware cases: attack chain, timeline, ATT&CK mapping, removal steps |
| [`docs/detection-heuristics.md`](docs/detection-heuristics.md) | Behaviour rules (processes, persistence, files, network), with signal strength and known false positives |
| [`docs/triage-playbook.md`](docs/triage-playbook.md) | Manual triage steps, and the allowlist of things confirmed to be normal |
| [`docs/open-source-references.md`](docs/open-source-references.md) | Open source antivirus and detection projects worth a look, grouped by role, with their licences |
| [`iocs/`](iocs/) | Machine-readable IOCs (JSON): hashes, paths, path patterns, scheduled tasks, network |
| [`rules/yara/`](rules/yara/) | Static YARA rules |

## Requirements 📦

| You need | What for |
| :-- | :-- |
| Windows 10 or 11, 64-bit | Running the scanner |
| Rust and cargo | Only for building it yourself |
| Internet access | Downloading driver intelligence. `--offline` works without it |

If you only want to read the cases, rules and IOCs, you don't need to install anything.

## Quick start 🚀

1. Download `aegis-windows-x64.zip` from the [latest release](https://github.com/jackychenlu/security/releases/latest).
2. Unpack the **whole** zip into a folder. `rules` and `iocs` have to stay next to the program, or it can't scan.
3. Double-click `aegis-gui.exe` for the graphical interface, or open a terminal in that folder and scan:

```powershell
.\aegis.exe scan      # read-only scan, changes nothing
```

Read through the list first and make sure there are no false positives. Only then run `clean`. If Windows or your antivirus blocks it, see [the FAQ](#-windows-or-my-antivirus-blocks-the-download).

The rules come with the download, so cases added later need a newer version. To build it yourself, see [The scanner (Rust)](#the-scanner-rust-).

## How the scanner works 🧭

```mermaid
flowchart TD
    S["aegis scan"] --> U["Update LOLDrivers<br>only if over a day old"]
    U --> F["Files<br>YARA, hashes, paths"]
    U --> P["Persistence<br>tasks, Run, Startup folder"]
    U --> D["Drivers<br>hash matching"]
    F --> W{"On the allowlist?"}
    P --> W
    D --> R
    W -->|"yes"| N["Skipped"]
    W -->|"no"| R["List<br>with signal strength"]
    R --> C["aegis clean<br>high and above, asks first"]
    C --> Q["Quarantine<br>backs up tasks and keys"]
    Q --> V["Checks once more by itself"]
    Q -.->|"quarantine restore"| O["Restored"]
```

Drivers are only reported, never quarantined automatically. The command to disable the service is shown instead.

## The scanner (Rust) 🔧

`crates/aegis-core` does the scanning and cleaning, `crates/aegis-cli` is the command line program, and `crates/aegis-gui` is the graphical interface. Rules are read straight from this repo's `rules/` and `iocs/`.

The commands below are for a version you built yourself. With the download there is nothing to build, and `.\` takes the place of `target\release\`.

```
git clone https://github.com/jackychenlu/security.git
cd security
cargo build --release
target\release\aegis-gui.exe                       # graphical interface: progress bar, choose what to quarantine, restore
target\release\aegis.exe rules                     # compile and check the rules
target\release\aegis.exe scan                      # read-only scan, changes nothing
target\release\aegis.exe scan --path D:\Downloads  # scan only this path
target\release\aegis.exe clean                     # scan, then quarantine items rated high or above (asks first)
target\release\aegis.exe quarantine list           # list quarantined items
target\release\aegis.exe quarantine restore <id>   # restore one
target\release\aegis.exe health                    # check Defender and core protection settings (read-only)
target\release\aegis.exe update                    # download the latest LOLDrivers now
target\release\aegis.exe hash <file>               # SHA-256 and Authenticode SHA-256, matched against LOLDrivers
```

- It is meant to fill gaps that Defender leaves, not to replace it:
  - `health`: real-time protection, tamper protection, definitions, exclusions, ASR rules, network protection and controlled folder access, plus the vulnerable driver blocklist and memory integrity (HVCI). The exclusions can't be read with normal permissions, and are then marked 無法檢查 (can't be checked).
  - Driver scan (BYOVD): driver services in the registry, `System32\drivers` and loaded drivers are matched by file hash and Authenticode hash against [LOLDrivers](https://www.loldrivers.io/) (Apache-2.0). Microsoft's blocklist is updated only once a quarter, and leaves some drivers unblocked for compatibility. Malicious counts as confirmed and vulnerable as medium. Being in a place the user can write to adds another medium, which together make high. `.sys` files in user folders are matched too, and never use the cache. Drivers are only reported, never quarantined automatically, and the command to disable the service is shown.
  - Threat intelligence is kept in `%LOCALAPPDATA%\Aegis\feeds` and downloaded again before a scan when it is more than a day old. If the download fails, the old data is used with a warning. `--offline` stays off the network.

- What it checks: YARA, known hashes, path IOCs and known persistence folders, plus F1, F2, F5, F6, S1, S2, S4, S6, P1, P2 and P6 from `detection-heuristics.md`. Persistence covers scheduled tasks, Run keys and the Startup folder.
- F5 finds download marks that were rewritten to `ZoneId=0`, a trick that makes a downloaded program look like a local file to get past SmartScreen.
- F6 unpacks Ren'Py `.rpa` and `.rpyc` files and checks compiled game scripts for code that operates the system. It only decompresses and compares strings. It doesn't rebuild pickles or run scripts. You can scan a game before you ever start it: `aegis scan --files-only --path <unpacked game folder>`.
- Cleaning does three things in order. First it ends the processes on the list, and any process running from a file or folder about to be quarantined. Then it backs up and removes scheduled tasks and Run keys. Last, it moves files and folders to quarantine (`%LOCALAPPDATA%\Aegis\Quarantine`), where files get a `.quarantine` extension. The last two can be restored, but a program that was ended isn't started again, and anything unsaved in it is lost.
- After cleaning, it checks once more by itself.
- Incremental cache (`%LOCALAPPDATA%\Aegis\scan-cache.bin`): clean files whose size and modified time haven't changed are skipped next time. Any change to the rule files, or a cache more than 7 days old, throws the whole cache away and scans everything again. Files with a hit or a read error are never cached. `--no-cache` forces a full scan. A scan limited with `--path` reads the cache but doesn't rewrite it.
- On the command line, a scan shows its stage, file count, percentage and estimated time left on one line.
- The allowlist for false positives is `rules/allowlist.json`, and matches the one in `triage-playbook.md`.
- `cargo test` includes an end-to-end test that uses harmless fake samples to go through detection, quarantine, the second check and restoring.

## Cases 🔬

- [An MSBuild loader disguised as a Ren'Py game](docs/case-studies/renpy-fake-game-msbuild-loader.md) (Chinese): DLL side-loading → MSI → 7 fake .NET projects plus MSBuild persistence. It uses binary padding to avoid scanning, timestomping and protection against being ended, detects virtual machines from BIOS strings, forges ZoneId=0 and runs things indirectly through forfiles. The site that spreads it repackages every download (two side-loading sets, Movavi and TortoiseSVN).

## Adding a case ✍️

1. Write the analysis in `docs/case-studies/<descriptive-name>.md`.
2. Put the IOCs in `iocs/<same-name>.json`, with the same fields as the existing file.
3. Put static rules in `rules/yara/<same_name_with_underscores>.yar`.
4. Add new behaviour rules to `detection-heuristics.md`, and name the source case.
5. Add anything you confirmed as normal to the allowlist in `triage-playbook.md`.
6. Mark any malware family name you haven't verified as 未驗證 (unverified). Don't draw conclusions from a single source.

## FAQ 🤔

### ❓ Do I still need Defender?

Yes. This fills gaps that Defender leaves. It doesn't replace it.

### ❓ Windows or my antivirus blocks the download

The files are not signed with a paid certificate, so Windows does not know who made them. GitHub builds them straight from the code in this repo, and `SHA256SUMS.txt` in the release lists the checksum.

- **Windows protected your PC:** choose **More info**, then **Run anyway**.
- **[Smart App Control](https://support.microsoft.com/windows/smart-app-control-faq-285ea03d-fa88-4d56-882e-6698afdb7003):** when it is on, it blocks unsigned programs and allows no exception for a single one.
- **A false alarm from your antivirus:** the scanner ends processes and moves files, and the rules in the download describe malware, so it may get flagged. Compare the checksum first, and build it yourself if you're not sure. Don't turn your antivirus off for it.

### ❓ It flagged a normal program

First check the allowlist in [`docs/triage-playbook.md`](docs/triage-playbook.md). Once you're sure an item is fine, you can add it to `rules/allowlist.json`.

### ❓ I cleaned something I shouldn't have

Find its id with `quarantine list`, then run `quarantine restore <id>`.

### ❓ `health` shows 無法檢查 (can't be checked)

Defender's exclusions can't be read with normal permissions. Run it as administrator.

## Sources and licences 📝

- The code, case files, IOCs and YARA rules in this repo are under the [MIT License](LICENSE).
- The hashes, paths and behaviour in the cases come from the author's on-site analysis after a real infection, and from static analysis of a second sample. Guesses such as the malware family are marked as unverified. Claims from public sandboxes (ANY.RUN, Triage) and Malwarebytes reports are credited where they appear in the case files. They are cited only for comparison, and the reports themselves are not included.
- The domains and IPs in the IOCs point to malicious infrastructure and are for detection only. **Do not connect to them.** The C2 IP is a shared Cloudflare address with low confidence, and must not be used by itself to block or condemn anything.
- The [LOLDrivers](https://www.loldrivers.io/) driver intelligence (Apache-2.0) is downloaded when the scanner runs and isn't distributed with this repo. It is kept on your machine in `%LOCALAPPDATA%\Aegis\feeds`.
- The third-party projects listed in `docs/open-source-references.md` are links and licence notes only. None of their code or rules are included. Follow each project's licence before you use it.

## Disclaimer ⚠️

This is a supplementary scanner, not a complete antivirus product, and it isn't guaranteed to detect or remove every malicious program. The detection rules come from a limited number of cases, and may flag harmless files or miss harmful ones. `clean` ends processes, quarantines files and disables persistence entries, so run the read-only `scan` first and check the list. Please don't obtain, run or share real malware. This repo contains no samples, only hashes and records of behaviour.

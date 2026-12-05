# Windows host patch series for Apollo

This branch (`host-patches`) is Apollo at upstream commit `0cd32aba` (v0.4.6 plus later upstream commits) with 69 patches,
one commit per patch, for running the engine as a managed background program on Windows. All changes keep the GPL-3.0 licence.
The tree after the last patch commit is the exact source of the shipped `sunshine.exe` (see `scripts/windows/SHIPPED-BUILD.json`).

Proposed tag: `v0.4.6-beta.6` (on the final commit; the patch series ends at the commit named in `SHIPPED-BUILD.json`).

## Build

1. Install MSYS2 UCRT64 with the Apollo Windows build dependencies (see the upstream documentation) and Node.js.
2. `git clone --recurse-submodules <this repository>` and check out the tag.
3. `powershell -File scripts/windows/build-engine.ps1` (set `-Msys2Bin` if MSYS2 is not in `C:\msys64`). The web UI is installed with `npm ci` from the committed `package-lock.json` (patch 0069), so the build is reproducible.
4. `powershell -File scripts/windows/verify-source.ps1` checks that the tree is the shipped source.

The build embeds the product manifest in `scripts/windows/product-manifest-0.6.0-beta.6-195.json`; the resulting `sunshine.exe` reports its product version with the product-info command-line option.

## Patches

| # | Patch |
|---|---|
| 0001 | Managed ui no upstream tray |
| 0002 | Modern mingw pointer declarations |
| 0003 | Companion request pairing |
| 0004 | Neutral unverified pairing label |
| 0005 | Pairing session lifetime |
| 0006 | Companion certificate binding |
| 0007 | Managed admin loopback only |
| 0008 | Session scoped close |
| 0009 | Session recovery and graceful close |
| 0010 | Managed background processes |
| 0011 | Managed virtual display lifecycle |
| 0012 | Managed display settings |
| 0013 | Managed display auto compatibility |
| 0014 | Managed independent display guardian |
| 0015 | Managed failed resume and independent display grace |
| 0016 | Managed inactive virtual display activation |
| 0017 | Managed stream start failure codes |
| 0018 | Managed configured foreign host ports |
| 0019 | Managed stream progress heartbeat |
| 0020 | Managed persistent recovery retry |
| 0021 | Managed transient display enumeration retry |
| 0022 | Managed display wait outside session lock |
| 0023 | Managed guardian test gate and cleanup |
| 0024 | Managed exhausted recovery retry reachability |
| 0025 | Managed display lease wait revalidation |
| 0026 | Managed session owned display leases |
| 0027 | Managed verified advertised mode switching |
| 0028 | Managed running game adoption |
| 0029 | Advertised display mode catalog |
| 0030 | Owner fenced idle desktop cleanup |
| 0031 | Preserve requested mode after topology |
| 0032 | Reconcile restored idle desktop in host |
| 0033 | Distinguish empty windows job from live process |
| 0034 | Preserve process launch error and context |
| 0035 | Launch within unrestricted tracking job |
| 0036 | Managed host requires administrator |
| 0037 | Persist advertised modes for umdf driver |
| 0038 | Product info and capabilities |
| 0039 | Owned session virtual dpi |
| 0040 | Adaptive session quality |
| 0041 | Independent physical display recovery |
| 0042 | Scoped start intent journal |
| 0043 | Scoped start native admission |
| 0044 | Withdraw unused start and expire intents |
| 0045 | Scoped start http failure status |
| 0046 | Quality mail pointer view build |
| 0047 | Host release native v2 |
| 0048 | Independent session close display recovery |
| 0049 | Owned session leave v2 |
| 0050 | Partial game runtime observation |
| 0051 | Release start lock on stream |
| 0052 | Leave paused session after display restore |
| 0053 | Settle blocked start cleanups |
| 0054 | Settle ended streaming starts |
| 0055 | Retire unclaimed starts before admission |
| 0056 | Replay completed close receipts |
| 0057 | Reconcile cancelled starts and blocked cleanups |
| 0058 | Managed trust recovery admission fence |
| 0059 | Place owned game on resume |
| 0060 | Existing game only admission |
| 0061 | Display recovery safe adoption |
| 0062 | Reboot session recovery |
| 0063 | Complete released start journal |
| 0064 | Recover monitor by edid identity |
| 0065 | Recover monitor across display adapters |
| 0066 | Stable web port bases for existing admission |
| 0067 | Release start slot after leave |
| 0068 | Test web port below dynamic range |
| 0069 | Webui reproducible npm ci |

---
# Apollo

Apollo is a self-hosted desktop stream host for [Artemis(Moonlight Noir)](https://github.com/ClassicOldSong/moonlight-android). Offering low latency, native client resolution, cloud gaming server capabilities with support for AMD, Intel, and Nvidia GPUs for hardware encoding. Software encoding is also available. A web UI is provided to allow configuration and client pairing from your favorite web browser. Pair from the local server or any mobile device.

Major features:

- [x] Built-in Virtual Display with HDR support that matches the resolution/framerate config of your client automatically
- [x] Permission management for clients
- [x] Clipboard sync
- [x] Commands for client connection/disconnection (checkout [Auto pause/resume games](https://github.com/ClassicOldSong/Apollo/wiki/Auto-pause-resume-games))
- [x] Input only mode

## Usage

Refer to LizardByte's documentation hosted on [Read the Docs](https://docs.lizardbyte.dev/projects/sunshine) for now.

Currently Virtual Display support is Windows only, Linux support is planned and will be implemented in the future.

## About Permission System

Check out the [Wiki](https://github.com/ClassicOldSong/Apollo/wiki/Permission-System)

> [!NOTE]
> The **FIRST** client paired with Apollo will be granted with FULL permissions, then other newly paired clients will only be granted with `View Streams` and `List Apps` permission. If you encounter `Permission Denied` error when trying to launch any app, go check the permission for that device and grant `Launch Apps` permission. The same applies to the situation when you find that you can't move mouse or type with keyboard on newly paired clients, grant the corresponding client `Mouse Input` and `Keyboard Input` permissions.

## About Virtual Display

> [!WARNING]
> ***It is highly recommend to remove any other virtual display solutions from your system and Apollo/Sunshine config, to reduce confusions and compatibility issues.***

> [!NOTE]
> **TL;DR** Just treat your Artemis/Moonlight client like a dedicated PnP monitor with Apollo.

Apollo uses SudoVDA for virtual display. It features auto resolution and framerate matching for your Artemis/Moonlight clients. The virtual display is created upon the stream starts and removed once the app quits. **If you do not see a new virtual display added or removed when the stream starts or stops, there may be a driver misconfiguration, or another persistent virtual display might still be active.**

The virtual display works just like any physically attached monitors with SudoVDA, there's completely no need for a super complicated solution to "fix" resolution configurations for your devices. Unlike all other solutions that reuses one identity or generate a random one each time for any virtual display sessions, **Apollo assigns a fixed identity for each Artemis/Moonlight client, so your display configuration will be automatically remembered and managed by Windows natively.**

## Configuration for dual GPU laptops

Apollo supports dual GPUs seamlessly.

If you want to use your dGPU, just set the `Adapter Name` to your dGPU and enable `Headless mode` in `Audio/Video` tab, save and restart your computer. No dummy plug is needed any more, the image will be rendered and encoded directly from your dGPU.

## About HDR

HDR starts supporting from Windows 11 23H2 and generally supported on 24H2. Some systems might not have HDR toggle on 23H2 and you just need to upgrade to 24H2. Any system lower than 23H2/Windows 10 will not have HDR option available.

> [!NOTE]
> The below section is written for professional media workers. It doesn't stop you from enabling HDR if you know what you're doing and have deep understanding about how HDR works.
>
> Apollo and SudoVDA can handle HDR just fine like any other streaming solutions.
>
> If you have had good experience with HDR previously, you can safely ignore this section.
>
> If you're curious, read on, but don't blame Apollo for poor HDR support.

Whether HDR streaming looks good, it depends completely on your client.

In short, ICC color correction should be totally useless while streaming HDR. It's your client's job to get HDR content displayed right, not the host. But in fact, it does affect the captured video stream and reflect changes on devices that can handle HDR correctly. On other devices that can't, the info is not respected at all.

It's very complicated to explain why HDR is a total mess, and why enabling HDR makes the image appear dark/yellow. If it's your first time got HDR streaming working, and thinks HDR looks awuful, you're right, but that's not Apollo's fault, it's your device that tone mapped SDR content to the maximum of the capability of its screen, there's no headroom for anything beyond that actual peak brightness for HDR. For details, please take a look [here](https://github.com/ClassicOldSong/Apollo/issues/164).

Usually Apple devices that have HDR capability can be trusted to have good results, other than that, your luck depends.

<details>
<summary>DEPRECATION ALERT</summary>

Enabling HDR is **generally not recommended** with **ANY streaming solutions** at this moment, probably in the long term. The issue with **HDR itself** is huge, with loads of semi-incompatible standards, and massive variance between device configurations and capabilities. Game support for HDR is still choppy.

SDR actually provides much more stable color accuracy, and are widely supported throughout most devices you can imagine. For games, art style can easily overcome the shortcoming with no HDR, and SDR has pretty standard workflows to ensure their visual performance. So HDR isn't *that* important in most of the cases.

</details>

## How to run multiple instances of Apollo for multiple virtual displays

Follow the instructions in the [Wiki](https://github.com/ClassicOldSong/Apollo/wiki/How-to-start-multiple-instances-of-Apollo).

## FAQ
Moved to [WiKi](https://github.com/ClassicOldSong/Apollo/wiki/FAQ)

## Stuttering Clinic
Here're some common causes and solutions for stutters: [WiKi](https://github.com/ClassicOldSong/Apollo/wiki/Stuttering-Clinic).

## Device specific setups
- Pixel devices might not be able to use native resolution:
  - Change the device resolution to High: https://github.com/ClassicOldSong/Apollo/issues/700

## System Requirements

> **Warning**: This table is a work in progress. Do not purchase hardware based on this.

**Minimum Requirements**

| **Component** | **Description** |
|---------------|-----------------|
| GPU           | AMD: VCE 1.0 or higher, see: [obs-amd hardware support](https://github.com/obsproject/obs-amd-encoder/wiki/Hardware-Support) |
|               | Intel: VAAPI-compatible, see: [VAAPI hardware support](https://www.intel.com/content/www/us/en/developer/articles/technical/linuxmedia-vaapi.html) |
|               | Nvidia: NVENC enabled cards, see: [nvenc support matrix](https://developer.nvidia.com/video-encode-and-decode-gpu-support-matrix-new) |
| CPU           | AMD: Ryzen 3 or higher |
|               | Intel: Core i3 or higher |
| RAM           | 4GB or more |
| OS            | Windows: 10+ (Windows Server requires [manual installation](https://github.com/nefarius/ViGEmBus/issues/153) for gamepad support) |
|               | macOS: 12+ |
|               | Linux/Debian: 11 (bullseye) |
|               | Linux/Fedora: 39+ |
|               | Linux/Ubuntu: 22.04+ (jammy) |
| Network       | Host: 5GHz, 802.11ac |
|               | Client: 5GHz, 802.11ac |

**4k Suggestions**

| **Component** | **Description** |
|---------------|-----------------|
| GPU           | AMD: Video Coding Engine 3.1 or higher |
|               | Intel: HD Graphics 510 or higher |
|               | Nvidia: GeForce GTX 1080 or higher |
| CPU           | AMD: Ryzen 5 or higher |
|               | Intel: Core i5 or higher |
| Network       | Host: CAT5e ethernet or better |
|               | Client: CAT5e ethernet or better |

**HDR Suggestions**

| **Component** | **Description** |
|---------------|-----------------|
| GPU           | AMD: Video Coding Engine 3.4 or higher |
|               | Intel: UHD Graphics 730 or higher |
|               | Nvidia: Pascal-based GPU (GTX 10-series) or higher |
| CPU           | AMD: todo |
|               | Intel: todo |
| Network       | Host: CAT5e ethernet or better |
|               | Client: CAT5e ethernet or better |

## Integrations

SudoVDA: Virtual Display Adapter Driver used in Apollo

[Artemis](https://github.com/ClassicOldSong/moonlight-android): Integrated Virtual Display options control from client side

**NOTE**: Artemis currently supports Android only. Other platforms will come later.

## Support

Currently support is only provided via GitHub Issues/Discussions.

No real time chat support will ever be provided for Apollo and Artemis. Including but not limited to:

- Discord
- Telegram
- Whatsapp
- QQ
- WeChat 

> When there's a chat, there're dramas. -- Confucius

## Downloads

[Releases](https://github.com/ClassicOldSong/Apollo/releases)

## Disclaimer

I got kicked from Moonlight and Sunshine's Discord server and banned from Sunshine's GitHub repo literally for helping people out.

This is what I got for finding a bug, opened an issue, getting no response, troubleshoot myself, fixed the issue myself, shared it by PR to the main repo hoping my efforts can help someone else during the maintenance gap.

Yes, I'm going away. [Apollo](https://github.com/ClassicOldSong/Apollo) and [Artemis(Moonlight Noir)](https://github.com/ClassicOldSong/moonlight-android) will no longer be compatible with OG Sunshine and OG Moonlight eventually, but they'll work even better with much more carefully designed features.

The Moonlight repo had stayed silent for 5 months, with nobody actually responding to issues, and people are getting totally no help besides the limited FAQ in their Discord server. I tried to answer issues and questions, solve problems within my ability but I got kicked out just for helping others.

**PRs for feature improvements are welcomed here unlike the main repo, your ideas are more likely to be appreciated and your efforts are actually being respected. We welcome people who can and willing to share their efforts, helping yourselves and other people in need.**

**Update**: They have contacted me and apologized for this incident, but the fact it **happened** still motivated me to start my own fork.

## License

GPLv3

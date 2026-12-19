use crate::engine::types::{Platform, Strategy};
use anyhow::Result;
use std::fs;
use std::path::{Path, PathBuf};

pub struct StrategyManager {
    lists_dir: PathBuf,
}

impl StrategyManager {
    pub fn new(base_dir: &Path) -> Self {
        Self {
            lists_dir: base_dir.join("lists"),
        }
    }

    /// Bump whenever the bundled domain lists below change so existing installs
    /// actually pick up the new content instead of keeping a stale first-run copy.
    pub const LISTS_VERSION: u32 = 4;

    pub fn ensure_lists(&self) -> Result<()> {
        fs::create_dir_all(&self.lists_dir)?;

        // Force a refresh of the managed lists when the bundled version is newer
        // than what's on disk (or the marker is missing). Below that threshold we
        // keep the "write only if absent" behaviour so nothing is churned needlessly.
        let version_path = self.lists_dir.join(".version");
        let on_disk_version: u32 = fs::read_to_string(&version_path)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        let force = on_disk_version < Self::LISTS_VERSION;

        let write_list = |filename: &str, content: &str| -> Result<()> {
            let path = self.lists_dir.join(filename);
            if force || !path.exists() {
                fs::write(&path, content)?;
            }
            Ok(())
        };

        // 1. YouTube / Googlevideo (Web, Video Streams, Thumbnails, Avatars)
        // NOTE: NEVER include generic 'googleapis.com' or '1e100.net' as it breaks Google OAuth / accounts / IDE APIs.
        write_list(
            "list-google.txt",
            "googlevideo.com\nyoutube.com\nyoutubekids.com\nytimg.com\ni.ytimg.com\nggpht.com\nyt.akamaized.net\nyoutu.be\nyoutubei.googleapis.com\nyoutube-nocookie.com\nyoutube-ui.l.google.com\nyt-video-upload.l.google.com\ngvt1.com\ngvt2.com\nvideo.google.com\nwide-youtube.l.google.com\nredirector.googlevideo.com\njnn-pa.googleapis.com\n",
        )?;

        // 2. Discord (Web, Desktop Gateway, Voice, Media, CDN, Updater)
        // NOTE: The Discord updater hosts (updates.discord.com, dl2.discordapp.net) MUST be desynced
        // here rather than DNS-pinned. Turkish ISPs inject TCP RST (WinError 10054) on the plaintext
        // ClientHello of these hosts; routing them through the DPI-desync rule is what actually fixes
        // the "Checking for updates" / "Update Failed" loop. Never add them to list-exclude.txt.
        write_list(
            "list-discord.txt",
            "discord.com\ndiscord.gg\ndiscordapp.com\ndiscordapp.net\ndiscord.media\ndiscordcdn.com\ngateway.discord.gg\ncdn.discordapp.com\nmedia.discordapp.net\nstatus.discord.com\ndiscordstatus.com\nlatency.discord.media\ndiscordapp.io\ndiscord.co\ndiscord.new\ndiscord.gift\ndiscord.gifts\ndiscord.dev\ndiscord.design\ndiscord.store\ndis.gd\ndiscordsays.com\ndiscord-activities.com\nfingerprint.discord.com\nremote-auth-gateway.discord.gg\nupdates.discord.com\ndl2.discordapp.net\nstable.dl2.discordapp.net\nrouter.discordapp.net\ndiscord-attachments-uploads-prd.storage.googleapis.com\n",
        )?;

        // 3. General Blocked Domains (WikiLeaks, Instagram, X/Twitter, etc.)
        write_list(
            "list-general.txt",
            "wikileaks.org\nwww.wikileaks.org\nwl-storage.org\nfile.wikileaks.org\ninstagram.com\ncdninstagram.com\nfbcdn.net\ntwitter.com\nx.com\nt.co\ntwimg.com\n",
        )?;

        // 4. Exclude Domains — never desync these.
        //    Google OAuth / account endpoints (desyncing them breaks sign-in on every Google app),
        //    LAN router admin panels, ISP speed-test and self-service sites (needed for captive-portal
        //    detection and for the user to pay their bill), and loopback.
        write_list(
            "list-exclude.txt",
            "127.0.0.1\nlocalhost\n::1\noauth2.googleapis.com\naccounts.google.com\naccounts.youtube.com\nmyaccount.google.com\nidentitytoolkit.googleapis.com\nsecuretoken.googleapis.com\ncloudresourcemanager.googleapis.com\nrouter.asus.com\ntplinkwifi.net\nmy.router\nspeedtest.net\nfast.com\nturktelekom.com.tr\nturkcell.com.tr\nvodafone.com.tr\nturknet.com.tr\nsuperonline.net\n",
        )?;

        // 5. IP-set All (DNS Providers only - never put CDN ranges here)
        write_list(
            "ipset-all.txt",
            "1.1.1.1\n1.0.0.1\n8.8.8.8\n8.8.4.4\n9.9.9.9\n149.112.112.112\n",
        )?;

        // 6. IP-set Exclude (Private LAN)
        write_list(
            "ipset-exclude.txt",
            "10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16\n127.0.0.0/8\n",
        )?;

        if force {
            let _ = fs::write(&version_path, Self::LISTS_VERSION.to_string());
        }

        Ok(())
    }

    pub fn list_strategies(&self, bin_dir: &Path, socks_port: u16) -> Vec<Strategy> {
        #[cfg(target_os = "macos")]
        {
            self.get_macos_strategies(bin_dir, socks_port)
        }
        #[cfg(target_os = "windows")]
        {
            let _ = socks_port;
            self.get_windows_strategies(bin_dir)
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let _ = socks_port;
            let _ = bin_dir;
            Vec::new()
        }
    }

    #[cfg(target_os = "macos")]
    fn get_macos_strategies(&self, _bin_dir: &Path, socks_port: u16) -> Vec<Strategy> {
        let l = |f: &str| self.lists_dir.join(f).to_string_lossy().to_string();

        // tpws (this binary's real CLI grammar — see `tpws --help`) is a
        // userspace SOCKS/transparent proxy, NOT nfqws/winws (the netfilter/
        // WinDivert packet-level DPI-desync tools). It has no `--dpi-desync`
        // method selector and no packet-level "fooling"/sequence-overlap
        // concept at all — those are unique to operating on raw, not-yet-
        // established packets, which a listening proxy never sees. Phase A
        // mechanical fixes only (no strategy redesign):
        //   - `--socks` takes no value; the bind address/port are separate
        //     flags. `--bind-addr=127.0.0.1` and `--maxconn=512` existed in
        //     this codebase's original macOS strategies and were dropped when
        //     these were rewritten to (incorrectly) mirror nfqws syntax.
        //   - `--port=443` here meant "match traffic on port 443", which is
        //     `--filter-tcp=443` (tpws's MULTI-STRATEGY section) — tpws's own
        //     `--port` is the port *tpws itself* listens on ("only one port
        //     number for all binds is supported" per --help), so reusing it
        //     as a per-rule traffic filter also silently overrode the real
        //     SOCKS listen port.
        //   - `--split-seqovl(-pattern)=` and `--fooling=` do not exist in
        //     tpws at all (confirmed against a full `--help` dump); every
        //     strategy that referenced them failed to parse, printed usage,
        //     and exited without ever attempting to bind. Removed here with
        //     no replacement — redesigning what these strategies should
        //     actually do instead (using tpws's real tamper primitives:
        //     --disorder, --oob, --tlsrec, --hostcase family,
        //     --tamper-start/--tamper-cutoff) is a separate, deliberate
        //     follow-up, not a mechanical fix.
        // Net effect: mac-alt9/mac-alt11/mac-general only differed in the
        // (now-removed) seqovl/fooling values, so they collapse to identical
        // argv below — noted for follow-up, not resolved in this phase.
        let socks_args = |port: u16| -> Vec<String> {
            vec![
                "--socks".to_string(),
                "--bind-addr=127.0.0.1".to_string(),
                format!("--port={}", port),
                "--maxconn=512".to_string(),
            ]
        };

        vec![
            Strategy {
                id: "mac-alt9".to_string(),
                name: "macOS ALT9 (Recommended)".to_string(),
                description: "Splits at TLS ClientHello mid-domain (Google/Discord + General, port 443) and sends the second fragment first, breaking naive DPI reassembly order.".to_string(),
                platform: Platform::MacOS,
                args: [socks_args(socks_port), vec![
                    "--filter-tcp=443".to_string(),
                    format!("--hostlist={}", l("list-google.txt")),
                    "--split-pos=1,midsld".to_string(),
                    "--disorder=tls".to_string(),
                    "--new".to_string(),
                    "--filter-tcp=443".to_string(),
                    format!("--hostlist={}", l("list-general.txt")),
                    format!("--hostlist-exclude={}", l("list-exclude.txt")),
                    "--split-pos=1,midsld".to_string(),
                    "--disorder=tls".to_string(),
                ]].concat(),
            },
            Strategy {
                id: "mac-alt11".to_string(),
                name: "macOS ALT11".to_string(),
                description: "Splits at TLS ClientHello mid-domain (Google/Discord + General, port 443) and injects an out-of-band byte, confusing DPI engines that don't handle TCP urgent data.".to_string(),
                platform: Platform::MacOS,
                args: [socks_args(socks_port), vec![
                    "--filter-tcp=443".to_string(),
                    format!("--hostlist={}", l("list-google.txt")),
                    "--split-pos=1,midsld".to_string(),
                    "--oob=tls".to_string(),
                    "--oob-data=0x00".to_string(),
                    "--new".to_string(),
                    "--filter-tcp=443".to_string(),
                    format!("--hostlist={}", l("list-general.txt")),
                    format!("--hostlist-exclude={}", l("list-exclude.txt")),
                    "--split-pos=1,midsld".to_string(),
                    "--oob=tls".to_string(),
                    "--oob-data=0x00".to_string(),
                ]].concat(),
            },
            Strategy {
                id: "mac-general".to_string(),
                name: "macOS General".to_string(),
                description: "Splits at TLS ClientHello mid-domain (Google/Discord + General, port 443) and fragments it into 2 TLS records, defeating DPI that only inspects the first record. Deepest, most resilient option.".to_string(),
                platform: Platform::MacOS,
                args: [socks_args(socks_port), vec![
                    "--filter-tcp=443".to_string(),
                    format!("--hostlist={}", l("list-google.txt")),
                    "--split-pos=1,midsld".to_string(),
                    "--tlsrec=1".to_string(),
                    "--new".to_string(),
                    "--filter-tcp=443".to_string(),
                    format!("--hostlist={}", l("list-general.txt")),
                    format!("--hostlist-exclude={}", l("list-exclude.txt")),
                    "--split-pos=1,midsld".to_string(),
                    "--tlsrec=1".to_string(),
                ]].concat(),
            },
            Strategy {
                id: "mac-alt3".to_string(),
                name: "macOS ALT3 (SNI-Split)".to_string(),
                description: "Lightweight, minimal split right at the TLS SNI extension boundary (port 443) with no extra tamper. Fastest option, worth trying first on lightly-censored connections.".to_string(),
                platform: Platform::MacOS,
                args: [socks_args(socks_port), vec![
                    "--filter-tcp=443".to_string(),
                    format!("--hostlist={}", l("list-general.txt")),
                    format!("--hostlist-exclude={}", l("list-exclude.txt")),
                    "--split-pos=sniext+1".to_string(),
                ]].concat(),
            },
            Strategy {
                id: "mac-alt10".to_string(),
                name: "macOS ALT10 (SLD-Split)".to_string(),
                description: "Splits at the second-level domain boundary (port 443).".to_string(),
                platform: Platform::MacOS,
                args: [socks_args(socks_port), vec![
                    "--filter-tcp=443".to_string(),
                    format!("--hostlist={}", l("list-general.txt")),
                    format!("--hostlist-exclude={}", l("list-exclude.txt")),
                    "--split-pos=midsld".to_string(),
                ]].concat(),
            },
            Strategy {
                id: "mac-http-hostmangle".to_string(),
                name: "macOS HTTP Host Mangle".to_string(),
                description: "Plain-HTTP (port 80) Host: header mangling — lowercases it, appends a trailing dot, and mixes the domain's case. Covers ISPs that block on a cleartext Host header match rather than TLS/SNI, which none of the other strategies address.".to_string(),
                platform: Platform::MacOS,
                args: [socks_args(socks_port), vec![
                    "--filter-tcp=80".to_string(),
                    format!("--hostlist={}", l("list-general.txt")),
                    format!("--hostlist-exclude={}", l("list-exclude.txt")),
                    "--hostcase".to_string(),
                    "--hostdot".to_string(),
                    "--domcase".to_string(),
                ]].concat(),
            },
        ]
    }

    fn get_windows_strategies(&self, bin_dir: &Path) -> Vec<Strategy> {
        let q = |f: &str| bin_dir.join(f).to_string_lossy().to_string();
        let l = |f: &str| self.lists_dir.join(f).to_string_lossy().to_string();

        let tls_g = q("tls_clienthello_www_google_com.bin");
        let tls_4 = q("tls_clienthello_4pda_to.bin");
        let _tls_m = q("tls_clienthello_max_ru.bin");
        let quic_g = q("quic_initial_www_google_com.bin");
        let quic_d = q("quic_initial_dbankcloud_ru.bin");
        let stun = q("stun.bin");

        let wf_full = vec![
            "--wf-tcp=80,443,2053,2083,2087,2096,8443".to_string(),
            "--wf-udp=443,19294-19344,50000-65535".to_string(),
        ];

        // Flowseal official multi-rule builder
        let build_windows_flowseal_rules = |r4_google: Vec<String>, r5_discord: Vec<String>, r6_general: Vec<String>, r7_ipset: Vec<String>| -> Vec<String> {
            let mut args = wf_full.clone();
            // Rule 1a: UDP 443 QUIC (Google / YouTube) - desync QUIC Initial for instant connect/fallback
            args.extend([
                "--filter-udp=443".to_string(),
                format!("--hostlist={}", l("list-google.txt")),
                "--dpi-desync=fake".to_string(),
                "--dpi-desync-repeats=11".to_string(),
                format!("--dpi-desync-fake-quic={}", quic_g),
                "--dpi-desync-cutoff=d4".to_string(),
                "--new".to_string(),
            ]);
            // Rule 1b: UDP 443 QUIC (Discord) - prevents 1.5-4s HTTP/3 QUIC blackhole stall before TCP fallback
            args.extend([
                "--filter-udp=443".to_string(),
                format!("--hostlist={}", l("list-discord.txt")),
                format!("--hostlist-exclude={}", l("list-exclude.txt")),
                "--dpi-desync=fake".to_string(),
                "--dpi-desync-repeats=6".to_string(),
                format!("--dpi-desync-fake-quic={}", quic_g),
                "--dpi-desync-cutoff=d4".to_string(),
                "--new".to_string(),
            ]);
            // Rule 1c: UDP 443 QUIC (General blocked sites)
            args.extend([
                "--filter-udp=443".to_string(),
                format!("--hostlist={}", l("list-general.txt")),
                format!("--hostlist-exclude={}", l("list-discord.txt")),
                format!("--hostlist-exclude={}", l("list-exclude.txt")),
                "--dpi-desync=fake".to_string(),
                "--dpi-desync-repeats=6".to_string(),
                format!("--dpi-desync-fake-quic={}", quic_g),
                "--dpi-desync-cutoff=d4".to_string(),
                "--new".to_string(),
            ]);
            // Rule 2: UDP Discord Voice (STUN & WebRTC) - 6 repeats on initial 3 discovery packets
            // speeds up RTC / ICE connection on strict ISP DPI without affecting voice stream overhead.
            args.extend([
                "--filter-udp=19294-19344,50000-65535".to_string(),
                "--filter-l7=discord,stun".to_string(),
                "--dpi-desync=fake".to_string(),
                format!("--dpi-desync-fake-stun={}", stun),
                "--dpi-desync-repeats=6".to_string(),
                "--dpi-desync-cutoff=d3".to_string(),
                "--new".to_string(),
            ]);

            // Rule 4: Google/YouTube TCP 80,443
            args.extend([
                "--filter-tcp=80,443".to_string(),
                format!("--hostlist={}", l("list-google.txt")),
                format!("--hostlist-exclude={}", l("list-exclude.txt")),
            ]);
            args.extend(r4_google);
            args.push("--new".to_string());

            // Rule 5: Discord Web / App / Gateway / CDN / Alt-HTTPS TCP
            args.extend([
                "--filter-tcp=80,443,2053,2083,2087,2096,8443".to_string(),
                format!("--hostlist={}", l("list-discord.txt")),
                format!("--hostlist-exclude={}", l("list-exclude.txt")),
            ]);
            args.extend(r5_discord);
            args.push("--new".to_string());

            // Rule 6: General Blocked TCP 80,443 (WikiLeaks, Instagram, X/Twitter, etc.)
            args.extend([
                "--filter-tcp=80,443".to_string(),
                format!("--hostlist={}", l("list-general.txt")),
                format!("--hostlist-exclude={}", l("list-discord.txt")),
                format!("--hostlist-exclude={}", l("list-exclude.txt")),
                format!("--ipset-exclude={}", l("ipset-exclude.txt")),
            ]);
            args.extend(r6_general);
            args.push("--new".to_string());

            // Rule 7: IP-set TCP Fallback
            args.extend([
                "--filter-tcp=80,443,8443".to_string(),
                format!("--ipset={}", l("ipset-all.txt")),
                format!("--hostlist-exclude={}", l("list-discord.txt")),
                format!("--hostlist-exclude={}", l("list-exclude.txt")),
                format!("--ipset-exclude={}", l("ipset-exclude.txt")),
            ]);
            args.extend(r7_ipset);
            args.push("--new".to_string());

            // Rule 8: UDP Game / Catch-All
            args.extend([
                "--filter-udp=12-65535".to_string(),
                format!("--ipset={}", l("ipset-all.txt")),
                format!("--ipset-exclude={}", l("ipset-exclude.txt")),
                "--dpi-desync=fake".to_string(),
                "--dpi-desync-repeats=12".to_string(),
                "--dpi-desync-any-protocol=1".to_string(),
                format!("--dpi-desync-fake-unknown-udp={}", quic_d),
                "--dpi-desync-cutoff=d2".to_string(),
            ]);

            args
        };

        let general_hostfakesplit = || -> Vec<String> {
            vec![
                "--dpi-desync=hostfakesplit".into(),
                "--dpi-desync-repeats=4".into(),
                "--dpi-desync-fooling=ts,md5sig".into(),
                "--dpi-desync-hostfakesplit-mod=host=www.google.com".into(),
            ]
        };
        let ipset_multisplit = || -> Vec<String> {
            vec![
                "--dpi-desync=multisplit".into(),
                "--dpi-desync-split-seqovl=568".into(),
                "--dpi-desync-split-pos=1".into(),
                format!("--dpi-desync-split-seqovl-pattern={}", tls_4),
                "--dpi-desync-cutoff=n2".into(),
            ]
        };

        let superonline_rule = || -> Vec<String> {
            vec![
                "--dpi-desync=fake,multisplit".into(),
                "--dpi-desync-split-pos=1,sniext+1".into(),
                "--dpi-desync-fooling=datanoack,md5sig".into(),
                "--dpi-desync-repeats=6".into(),
                format!("--dpi-desync-fake-tls={}", tls_g),
                "--dpi-desync-fake-tls-mod=rnd,sni=www.google.com".into(),
            ]
        };
        let superonline_ttl_rule = || -> Vec<String> {
            vec![
                "--dpi-desync=fake,multisplit".into(),
                "--dpi-desync-split-pos=1,midsld".into(),
                "--dpi-desync-autottl=2:3-20".into(),
                "--dpi-desync-repeats=6".into(),
                format!("--dpi-desync-fake-tls={}", tls_g),
                "--dpi-desync-fake-tls-mod=rnd,sni=www.google.com".into(),
            ]
        };
        let turktelekom_rule = || -> Vec<String> {
            vec![
                "--dpi-desync=fake,multisplit".into(),
                "--dpi-desync-split-pos=1,midsld".into(),
                "--dpi-desync-fooling=badseq,md5sig".into(),
                "--dpi-desync-repeats=4".into(),
                format!("--dpi-desync-fake-tls={}", tls_g),
                "--dpi-desync-fake-tls-mod=rnd,sni=www.google.com".into(),
            ]
        };
        let kablonet_vodafone_rule = || -> Vec<String> {
            vec![
                "--dpi-desync=fake,multidisorder".into(),
                "--dpi-desync-split-pos=1,midsld".into(),
                "--dpi-desync-fooling=badseq".into(),
                "--dpi-desync-badseq-increment=2".into(),
                "--dpi-desync-repeats=4".into(),
                format!("--dpi-desync-fake-tls={}", tls_g),
                "--dpi-desync-fake-tls-mod=rnd,sni=www.google.com".into(),
            ]
        };

        vec![
            Strategy {
                id: "win-general".to_string(),
                name: "Windows General (TurkNet / Flowseal Multi-Rule - Recommended)".to_string(),
                description: "Low-latency multi-split desync (Google/YouTube + Discord TCP/QUIC + General Hostfakesplit). Ideal for TurkNet and light DPI.".to_string(),
                platform: Platform::Windows,
                args: build_windows_flowseal_rules(
                    vec!["--dpi-desync=multisplit".into(), "--dpi-desync-split-pos=1,sniext+1".into(), "--dpi-desync-split-seqovl=681".into(), format!("--dpi-desync-split-seqovl-pattern={}", tls_g), "--dpi-desync-fooling=ts".into()],
                    vec!["--dpi-desync=multisplit".into(), "--dpi-desync-split-pos=1,sniext+1".into(), "--dpi-desync-split-seqovl=681".into(), format!("--dpi-desync-split-seqovl-pattern={}", tls_g), "--dpi-desync-fooling=ts".into()],
                    general_hostfakesplit(),
                    ipset_multisplit(),
                ),
            },
            Strategy {
                id: "win-superonline".to_string(),
                name: "Windows Superonline (Datanoack + MD5Sig + Multi-Split)".to_string(),
                description: "Optimized for Turkcell Superonline DPI using datanoack + md5sig fooling, SNI-boundary multisplit, and randomized fake ClientHello.".to_string(),
                platform: Platform::Windows,
                args: build_windows_flowseal_rules(
                    superonline_rule(),
                    superonline_rule(),
                    superonline_rule(),
                    ipset_multisplit(),
                ),
            },
            Strategy {
                id: "win-superonline-ttl".to_string(),
                name: "Windows Superonline / Strict ISP (AutoTTL + Multi-Split)".to_string(),
                description: "Uses dynamic hop-aware AutoTTL (2:3-20) so fake packets expire right after the ISP DPI box before reaching Discord/YouTube servers (zero retransmit lag).".to_string(),
                platform: Platform::Windows,
                args: build_windows_flowseal_rules(
                    superonline_ttl_rule(),
                    superonline_ttl_rule(),
                    superonline_ttl_rule(),
                    ipset_multisplit(),
                ),
            },
            Strategy {
                id: "win-turktelekom".to_string(),
                name: "Windows Turk Telekom (Badseq + Midsld Multi-Split)".to_string(),
                description: "Optimized for Turk Telekom Sandvine/Procera DPI with badseq+md5sig fooling and mid-domain splitting.".to_string(),
                platform: Platform::Windows,
                args: build_windows_flowseal_rules(
                    turktelekom_rule(),
                    turktelekom_rule(),
                    turktelekom_rule(),
                    ipset_multisplit(),
                ),
            },
            Strategy {
                id: "win-kablonet-vodafone".to_string(),
                name: "Windows Kablonet / Vodafone (Multi-Disorder + Badseq)".to_string(),
                description: "Sends out-of-order TLS ClientHello segments (multidisorder) with badseq to defeat stateful reassembling DPI on Kablonet, Vodafone, and strict TT nodes.".to_string(),
                platform: Platform::Windows,
                args: build_windows_flowseal_rules(
                    kablonet_vodafone_rule(),
                    kablonet_vodafone_rule(),
                    kablonet_vodafone_rule(),
                    ipset_multisplit(),
                ),
            },
            Strategy {
                id: "win-alt".to_string(),
                name: "Windows ALT (Fake + Hostfakesplit)".to_string(),
                description: "Fake TLS injection with timestamp fooling + Google SNI hostfakesplit.".to_string(),
                platform: Platform::Windows,
                args: build_windows_flowseal_rules(
                    vec!["--dpi-desync=fake".into(), "--dpi-desync-repeats=6".into(), "--dpi-desync-fooling=ts".into(), format!("--dpi-desync-fake-tls={}", tls_g)],
                    vec!["--dpi-desync=fake".into(), "--dpi-desync-repeats=6".into(), "--dpi-desync-fooling=ts".into(), format!("--dpi-desync-fake-tls={}", tls_g)],
                    general_hostfakesplit(),
                    ipset_multisplit(),
                ),
            },
            Strategy {
                id: "win-alt9".to_string(),
                name: "Windows ALT9 (Badsum Multi-Split)".to_string(),
                description: "Multi-split desynchronization with Badsum TCP checksum fooling (works when ISP strips TCP timestamps/MD5).".to_string(),
                platform: Platform::Windows,
                args: build_windows_flowseal_rules(
                    vec!["--dpi-desync=multisplit".into(), "--dpi-desync-split-pos=1,sniext+1".into(), "--dpi-desync-split-seqovl=681".into(), format!("--dpi-desync-split-seqovl-pattern={}", tls_g), "--dpi-desync-fooling=badsum".into()],
                    vec!["--dpi-desync=multisplit".into(), "--dpi-desync-split-pos=1,sniext+1".into(), "--dpi-desync-split-seqovl=681".into(), format!("--dpi-desync-split-seqovl-pattern={}", tls_g), "--dpi-desync-fooling=badsum".into()],
                    vec!["--dpi-desync=multisplit".into(), "--dpi-desync-split-pos=1,sniext+1".into(), "--dpi-desync-fooling=badsum".into()],
                    ipset_multisplit(),
                ),
            },
            Strategy {
                id: "win-alt11".to_string(),
                name: "Windows ALT11 (Pos 2 + SNI Ext)".to_string(),
                description: "Multi-split at position 2 and SNI extension + 1 with 679 byte pattern overlap.".to_string(),
                platform: Platform::Windows,
                args: build_windows_flowseal_rules(
                    vec!["--dpi-desync=multisplit".into(), "--dpi-desync-split-pos=2,sniext+1".into(), "--dpi-desync-split-seqovl=679".into(), format!("--dpi-desync-split-seqovl-pattern={}", tls_g), "--dpi-desync-fooling=ts".into()],
                    vec!["--dpi-desync=multisplit".into(), "--dpi-desync-split-pos=2,sniext+1".into(), "--dpi-desync-split-seqovl=679".into(), format!("--dpi-desync-split-seqovl-pattern={}", tls_g), "--dpi-desync-fooling=ts".into()],
                    general_hostfakesplit(),
                    ipset_multisplit(),
                ),
            },
            Strategy {
                id: "win-alt3".to_string(),
                name: "Windows ALT3 (Fake + Hostfakesplit AltOrder)".to_string(),
                description: "Fake TLS ClientHello + hostfakesplit with altorder modifier for resistant ISP nodes.".to_string(),
                platform: Platform::Windows,
                args: build_windows_flowseal_rules(
                    vec!["--dpi-desync=fake,hostfakesplit".into(), "--dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.google.com".into(), "--dpi-desync-hostfakesplit-mod=host=www.google.com,altorder=1".into(), "--dpi-desync-fooling=ts".into()],
                    vec!["--dpi-desync=fake,hostfakesplit".into(), "--dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.google.com".into(), "--dpi-desync-hostfakesplit-mod=host=www.google.com,altorder=1".into(), "--dpi-desync-fooling=ts".into()],
                    vec!["--dpi-desync=fake,hostfakesplit".into(), "--dpi-desync-fake-tls-mod=rnd,dupsid,sni=www.google.com".into(), "--dpi-desync-hostfakesplit-mod=host=www.google.com,altorder=1".into(), "--dpi-desync-fooling=ts".into()],
                    ipset_multisplit(),
                ),
            },
            Strategy {
                id: "win-simple-fake".to_string(),
                name: "Windows Simple Fake (AutoTTL Fast Injection)".to_string(),
                description: "Lightweight fake TLS ClientHello injection with dynamic AutoTTL (2:3-20) fooling.".to_string(),
                platform: Platform::Windows,
                args: build_windows_flowseal_rules(
                    vec!["--dpi-desync=fake".into(), "--dpi-desync-repeats=4".into(), "--dpi-desync-autottl=2:3-20".into(), format!("--dpi-desync-fake-tls={}", tls_g)],
                    vec!["--dpi-desync=fake".into(), "--dpi-desync-repeats=4".into(), "--dpi-desync-autottl=2:3-20".into(), format!("--dpi-desync-fake-tls={}", tls_g)],
                    general_hostfakesplit(),
                    ipset_multisplit(),
                ),
            },
        ]
    }
}

pub struct StrategyConfigManager;

impl StrategyConfigManager {
    /// List of paths to check for persistent strategy config (User home and ProgramData)
    pub fn config_paths() -> Vec<std::path::PathBuf> {
        let mut paths = Vec::new();

        // 0. Root daemon (launchd gives it no HOME, so the HOME-derived path
        //    below is relative and silently never round-trips): the same
        //    fixed system path EngineConfig::default(), ProcessHandle's
        //    engine.log, and Logger now use. Tried first so save/load actually
        //    persist the selected/auto-tuned strategy across daemon restarts
        //    instead of silently forgetting it every time.
        #[cfg(target_os = "macos")]
        {
            let is_root = unsafe { libc::geteuid() == 0 };
            if is_root {
                paths.push(std::path::PathBuf::from("/Library/Application Support/GhostLink/data/selected_strategy.txt"));
            }
        }

        // 1. User Home ~/.ghostlink/selected_strategy.txt (always user-writable, authoritative)
        let home = std::env::var("USERPROFILE")
            .or_else(|_| std::env::var("HOME"))
            .unwrap_or_else(|_| ".".to_string());
        paths.push(std::path::PathBuf::from(home).join(".ghostlink").join("selected_strategy.txt"));

        // 2. Windows shared ProgramData. The user-writable `state\` subdir is the write
        //    target for the tray/CLI; the legacy root path is kept only as a read
        //    fallback so existing installs still pick up their saved strategy.
        #[cfg(target_os = "windows")]
        {
            let pdata = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
            let base = std::path::PathBuf::from(pdata).join("GhostLink");
            paths.push(base.join("state").join("selected_strategy.txt"));
            paths.push(base.join("selected_strategy.txt"));
        }

        paths
    }

    /// Save the selected strategy ID persistently
    pub fn save_selected_strategy(strategy_id: &str) -> Result<()> {
        let trimmed = strategy_id.trim();
        if trimmed.is_empty() {
            return Ok(());
        }

        for path in Self::config_paths() {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(&path, trimmed);
        }

        Ok(())
    }

    /// Load the selected strategy ID, or return platform default
    pub fn load_selected_strategy() -> String {
        for path in Self::config_paths() {
            if let Ok(content) = std::fs::read_to_string(&path) {
                let trimmed = content.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_string();
                }
            }
        }

        // Platform default if never saved
        #[cfg(target_os = "windows")]
        {
            "win-general".to_string()
        }
        #[cfg(not(target_os = "windows"))]
        {
            "mac-alt9".to_string()
        }
    }
}

#[cfg(all(test, target_os = "windows"))]
mod windows_tests {
    use super::*;

    #[test]
    fn windows_strategies_cover_all_turkish_isps_and_discord_rules() {
        let mgr = StrategyManager::new(Path::new(r"C:\ProgramData\GhostLink"));
        let strategies = mgr.list_strategies(Path::new(r"C:\ProgramData\GhostLink\bin\win32"), 1080);
        assert!(strategies.len() >= 10, "Expected at least 10 Windows ISP strategies");

        let ids: Vec<&str> = strategies.iter().map(|s| s.id.as_str()).collect();
        for required in [
            "win-general",
            "win-superonline",
            "win-superonline-ttl",
            "win-turktelekom",
            "win-kablonet-vodafone",
        ] {
            assert!(ids.contains(&required), "Missing required ISP strategy: {}", required);
        }

        for strat in &strategies {
            let joined = strat.args.join(" ");
            assert!(
                joined.contains("--filter-udp=443") && joined.contains("list-discord.txt"),
                "Strategy {} missing Discord UDP 443 QUIC rule",
                strat.id
            );
            assert!(
                joined.contains("--wf-tcp=80,443,2053,2083,2087,2096,8443"),
                "Strategy {} missing Discord Cloudflare alt-HTTPS ports",
                strat.id
            );
            assert!(
                joined.contains("--filter-l7=discord,stun --dpi-desync=fake") && joined.contains("--dpi-desync-repeats=6"),
                "Strategy {} missing boosted Discord Voice UDP repeats=6",
                strat.id
            );
            assert!(
                !joined.contains("ozon.ru"),
                "Strategy {} still references legacy ozon.ru modifier",
                strat.id
            );
            assert!(
                !joined.contains("fake,fakedsplit"),
                "Strategy {} uses invalid winws desync combo fake,fakedsplit",
                strat.id
            );
        }
    }

    #[test]
    fn windows_native_win32_queries_work_without_panicking() {
        let adapters = crate::engine::SystemProxyManager::detect_active_windows_adapters();
        for a in &adapters {
            assert!(!a.contains('*'), "Virtual Wi-Fi Direct adapter should be excluded: {}", a);
            assert!(!a.to_lowercase().contains("bluetooth"), "Bluetooth adapter should be excluded: {}", a);
        }
        let _autostart = crate::engine::AutoStartManager::is_enabled();
        let _wg = crate::engine::WireGuardManager::status("wg0-pc");
        let _wd = crate::engine::process::windivert_is_resident();
    }

    #[test]
    fn windows_ensure_lists_writes_v4_discord_and_exclude_lists() {
        let tmp = std::env::temp_dir().join(format!("ghostlink_list_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let mgr = StrategyManager::new(&tmp);
        mgr.ensure_lists().expect("ensure_lists should succeed");

        let ver = std::fs::read_to_string(tmp.join("lists").join(".version")).unwrap();
        assert_eq!(ver.trim(), StrategyManager::LISTS_VERSION.to_string());

        let discord = std::fs::read_to_string(tmp.join("lists").join("list-discord.txt")).unwrap();
        for domain in [
            "discord.com",
            "gateway.discord.gg",
            "updates.discord.com",
            "dl2.discordapp.net",
            "discord.media",
            "discord-attachments-uploads-prd.storage.googleapis.com",
        ] {
            assert!(discord.lines().any(|l| l.trim() == domain), "Missing {} in list-discord.txt", domain);
        }

        let exclude = std::fs::read_to_string(tmp.join("lists").join("list-exclude.txt")).unwrap();
        assert!(!exclude.contains("discord.com"), "discord.com must never be excluded");
        assert!(exclude.contains("accounts.google.com"), "Google OAuth must remain excluded");

        let _ = std::fs::remove_dir_all(&tmp);
    }
}


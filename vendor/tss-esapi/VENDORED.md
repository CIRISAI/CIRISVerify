# tss-esapi 7.7.0, with the TBS TCTI

This is the published crate tss-esapi 7.7.0 (crates.io; `.crate` SHA-256
3f10b25a84912b894d0e6d68f4a3771c923e9c44ddaaed7920cde92ed28aa84e, the
checksum Cargo.lock recorded for it), `src/`, `build.rs`, `Cargo.toml`,
`LICENSE` and `README.md` only (its `tests/` are not carried), with one change:
`src/tcti_ldr.rs` gains `TctiNameConf::Tbs`, the TPM Base Services connector on
Windows, as upstream added it in commit 69cec37883 ("Adds a TBS TctiNameConf",
parallaxsecond/rust-tss-esapi), which is released only in tss-esapi 8.0
(alpha at the time of vendoring). tpm2-tss's TCTI loader on Windows knows only
`tbs`, `mssim` and `swtpm`, so without this the Windows plugin cannot reach the
TPM.

The workspace applies it with `[patch.crates-io]`, so every target builds this
copy; Linux and macOS behaviour is unchanged (the variant is only named on
Windows). Remove it, and the patch, when the plugin moves to a released
tss-esapi that carries `Tbs`.

//! Download and install Ghidra releases from GitHub.
//!
//! The module is split into two layers so other tools can embed the installer:
//! the silent core ([`resolve_release`], [`download_file_with`],
//! [`extract_zip_with`]) prints nothing, reports progress through callbacks,
//! and lets callers pick the TLS policy; the CLI-facing wrappers
//! ([`resolve_version_url`], [`download_file`], [`extract_zip`],
//! [`install_ghidra`]) preserve the historical `ghidra setup` behavior
//! (println status lines, indicatif progress bars, proxy-tolerant TLS). The
//! deliberate behavior changes over the historical code: a 30s connect
//! timeout so a dead network fails instead of hanging, pinned versions
//! resolving the real `Ghidra_<ver>_build` tag shape (the bare tag never
//! existed, so `--version` always 404'd before), and multi-root archives
//! being rejected instead of silently misdetecting their install root.

use anyhow::{anyhow, Context, Result};
use futures_util::StreamExt;
use indicatif::{ProgressBar, ProgressStyle};
use serde::Deserialize;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// GitHub release asset information
#[derive(Deserialize, Debug)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
    size: u64,
}

/// GitHub release information
#[derive(Deserialize, Debug)]
struct GithubRelease {
    tag_name: String,
    assets: Vec<GithubAsset>,
}

/// A Ghidra release asset resolved from the GitHub API, ready to download.
#[derive(Debug, Clone)]
pub struct ResolvedRelease {
    /// The asset's download URL.
    pub url: String,
    /// The asset's file name (e.g. `ghidra_12.1.4_PUBLIC_20250602.zip`).
    pub name: String,
    /// The release's git tag (e.g. `Ghidra_12.1.4_build`).
    pub tag: String,
    /// The asset's size in bytes.
    pub size: u64,
}

/// Build the HTTP client the setup requests use.
///
/// `accept_invalid_certs` preserves the historical `ghidra setup` tolerance of
/// TLS-intercepting proxies; strict embedders pass `false`. The connect
/// timeout keeps a dead network from hanging a setup indefinitely.
fn http_client(accept_invalid_certs: bool) -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent("ghidra-cli")
        .connect_timeout(Duration::from_secs(30))
        .danger_accept_invalid_certs(accept_invalid_certs)
        .build()?)
}

/// Pick the binary zip distribution out of a release's assets.
fn select_zip_asset(release: &GithubRelease) -> Result<&GithubAsset> {
    release
        .assets
        .iter()
        .find(|a| a.name.ends_with(".zip") && !a.name.contains("src"))
        .ok_or_else(|| anyhow!("No zip distribution found in release assets"))
}

/// The release-tag API urls a pinned version resolves through, in order.
///
/// Every real NSA release tag ends in `_build` (e.g. `Ghidra_12.1.4_build`),
/// so a bare version like `12.1.4` (or a full tag the user pasted) tries the
/// conventional tag first, with the bare tag kept as a fallback for any
/// future release that drops the suffix.
fn tag_urls(version: &str) -> (String, String) {
    const TAGS: &str = "https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/tags";
    let bare = version.strip_suffix("_build").unwrap_or(version);
    (
        format!("{TAGS}/Ghidra_{bare}_build"),
        format!("{TAGS}/Ghidra_{bare}"),
    )
}

/// Fetch one release from the GitHub API, mapping a 404 to `None`.
async fn fetch_release(client: &reqwest::Client, url: &str) -> Result<Option<GithubRelease>> {
    let mut request = client.get(url);
    // Use GITHUB_TOKEN if available (avoids 60 req/hour unauthenticated rate limit)
    if let Ok(token) = std::env::var("GITHUB_TOKEN") {
        request = request.bearer_auth(token);
    }
    let response = request.send().await?;
    // a missing tag is a lookup miss, not an http failure
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    Ok(Some(response.error_for_status()?.json().await?))
}

/// Resolve a Ghidra release from the GitHub API, printing nothing.
///
/// Like [`resolve_release`], but reports the resolved tag through a callback
/// before the asset selection can fail, so a status UI can echo the release
/// it found even for a release with no installable zip.
pub async fn resolve_release_with(
    version: Option<&str>,
    accept_invalid_certs: bool,
    mut on_release: impl FnMut(&str),
) -> Result<ResolvedRelease> {
    let client = http_client(accept_invalid_certs)?;
    let release = match version {
        Some(ver) => {
            // try the conventional `_build` tag first, then the bare tag
            let (tagged, bare) = tag_urls(ver);
            let found = match fetch_release(&client, &tagged)
                .await
                .context(format!("Could not find Ghidra version {}", ver))?
            {
                Some(release) => Some(release),
                None => fetch_release(&client, &bare)
                    .await
                    .context(format!("Could not find Ghidra version {}", ver))?,
            };
            found.ok_or_else(|| anyhow!("Could not find Ghidra version {}", ver))?
        }
        None => fetch_release(
            &client,
            "https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/latest",
        )
        .await?
        .ok_or_else(|| anyhow!("Could not fetch the latest Ghidra release"))?,
    };
    on_release(&release.tag_name);
    let zip_asset = select_zip_asset(&release)?;
    Ok(ResolvedRelease {
        url: zip_asset.browser_download_url.clone(),
        name: zip_asset.name.clone(),
        size: zip_asset.size,
        tag: release.tag_name,
    })
}

/// Resolve a Ghidra release from the GitHub API, printing nothing.
///
/// If `version` is None, fetches the latest release. A `GITHUB_TOKEN` env var
/// is applied to the API requests when set (avoids the 60 req/hour
/// unauthenticated rate limit); the asset download itself needs no auth. This
/// is the silent, embeddable core of [`resolve_version_url`]: callers own the
/// status UI and the TLS policy.
pub async fn resolve_release(
    version: Option<&str>,
    accept_invalid_certs: bool,
) -> Result<ResolvedRelease> {
    resolve_release_with(version, accept_invalid_certs, |_| {}).await
}

/// Resolve the download URL for a Ghidra release, with CLI status lines.
/// If version is None, fetches the latest release.
pub async fn resolve_version_url(version: Option<String>) -> Result<(String, String, String)> {
    match &version {
        Some(ver) => println!("Fetching release info for Ghidra {}...", ver),
        None => println!("Fetching latest Ghidra release info..."),
    }
    // echo the tag as soon as it resolves, before asset selection can fail
    let release = resolve_release_with(version.as_deref(), true, |tag| {
        println!("Found release: {}", tag);
    })
    .await?;
    Ok((release.url, release.name, release.tag))
}

/// Download a file, reporting progress through a callback and printing nothing.
///
/// The callback receives the bytes written so far and the total size from the
/// response's Content-Length header when one is known. This is the silent,
/// embeddable core of [`download_file`]: callers own the progress UI and the
/// TLS policy.
pub async fn download_file_with(
    url: &str,
    path: &Path,
    accept_invalid_certs: bool,
    mut progress: impl FnMut(u64, Option<u64>),
) -> Result<()> {
    let client = http_client(accept_invalid_certs)?;
    let res = client
        .get(url)
        .send()
        .await?
        .error_for_status()
        .context("Download request failed")?;
    let total_size = res.content_length();
    // report the total up front so progress UIs can size themselves
    progress(0, total_size);

    let mut file = File::create(path)?;
    let mut stream = res.bytes_stream();
    let mut written: u64 = 0;

    while let Some(item) = stream.next().await {
        let chunk = item.context("Error reading download stream")?;
        file.write_all(&chunk)?;
        written += chunk.len() as u64;
        progress(written, total_size);
    }

    Ok(())
}

/// Download a file with a progress bar.
pub async fn download_file(url: &str, path: &Path) -> Result<()> {
    let pb = ProgressBar::new(0);
    pb.set_style(ProgressStyle::default_bar()
        .template("{msg}\n{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({eta})")?
        .progress_chars("#>-"));
    pb.set_message(format!(
        "Downloading {}",
        path.file_name().unwrap_or_default().to_string_lossy()
    ));

    download_file_with(url, path, true, |written, total| {
        pb.set_length(total.unwrap_or(0));
        pb.set_position(written);
    })
    .await?;

    pb.finish_with_message("Download complete");
    Ok(())
}

/// Extract a zip file, reporting progress through a callback and printing nothing.
///
/// Returns the path to the extracted root directory: the single top-level
/// path component every entry lives under (an archive with several top-level
/// roots is rejected, since its install root would be ambiguous). Unix file
/// modes are preserved, so `support/analyzeHeadless` stays executable;
/// directory modes are applied only after every entry extracted, so a
/// read-only directory in the archive cannot block its own children. The
/// callback receives the entries extracted so far and the archive's total
/// entry count. This is the silent, embeddable core of [`extract_zip`]:
/// callers own the progress UI.
pub fn extract_zip_with(
    zip_path: &Path,
    target_dir: &Path,
    mut progress: impl FnMut(usize, usize),
) -> Result<PathBuf> {
    let file = File::open(zip_path)?;
    let mut archive = zip::ZipArchive::new(file)?;

    let total_files = archive.len();
    // report the total up front so progress UIs can size themselves
    progress(0, total_files);

    // Track every distinct top-level component so the root is unambiguous
    let mut roots: Vec<std::ffi::OsString> = Vec::new();
    // Directory modes are applied after the loop; applying them inline could
    // make a directory read-only before its own children extract into it
    #[cfg(unix)]
    let mut dir_modes: Vec<(PathBuf, u32)> = Vec::new();

    for i in 0..archive.len() {
        let mut file = archive.by_index(i)?;
        let outpath = match file.enclosed_name() {
            Some(path) => target_dir.join(path),
            None => continue,
        };

        // Record the entry's top-level component (the first Normal one, so a
        // `./` prefix never counts as a root of its own)
        let root = file.enclosed_name().and_then(|path| {
            path.components().find_map(|component| match component {
                std::path::Component::Normal(part) => Some(part.to_os_string()),
                _ => None,
            })
        });
        if let Some(root) = root {
            if !roots.contains(&root) {
                roots.push(root);
            }
        }

        if file.name().ends_with('/') {
            std::fs::create_dir_all(&outpath)?;
        } else {
            if let Some(p) = outpath.parent() {
                if !p.exists() {
                    std::fs::create_dir_all(p)?;
                }
            }
            let mut outfile = File::create(&outpath)?;
            std::io::copy(&mut file, &mut outfile)?;
        }

        // Set permissions on Unix: files inline, directories deferred
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Some(mode) = file.unix_mode() {
                if file.name().ends_with('/') {
                    dir_modes.push((outpath.clone(), mode));
                } else {
                    std::fs::set_permissions(&outpath, std::fs::Permissions::from_mode(mode)).ok();
                }
            }
        }

        progress(i + 1, total_files);
    }

    // Apply the deferred directory modes deepest-first, so a restrictive
    // parent mode never blocks setting a child's
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        dir_modes.sort_by_key(|(path, _)| std::cmp::Reverse(path.components().count()));
        for (path, mode) in dir_modes {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).ok();
        }
    }

    // Exactly one top-level component names the install root
    match roots.as_slice() {
        [root] => Ok(target_dir.join(root)),
        [] => Err(anyhow!("Could not determine extracted directory")),
        many => Err(anyhow!(
            "the archive must contain a single top-level directory, found {}: {}",
            many.len(),
            many.iter()
                .map(|root| root.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

/// Extract a zip file to the target directory, with a progress bar.
/// Returns the path to the extracted Ghidra directory.
pub fn extract_zip(zip_path: &Path, target_dir: &Path) -> Result<PathBuf> {
    println!("Extracting...");

    let pb = ProgressBar::new(0);
    pb.set_style(
        ProgressStyle::default_bar()
            .template(
                "{msg}\n{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {pos}/{len}",
            )?
            .progress_chars("#>-"),
    );
    pb.set_message("Extracting files");

    let root_dir = extract_zip_with(zip_path, target_dir, |done, total| {
        pb.set_length(total as u64);
        pb.set_position(done as u64);
    })?;

    pb.finish_with_message("Extraction complete");

    Ok(root_dir)
}

/// Install Ghidra to the specified directory.
/// Returns the path to the installed Ghidra directory.
pub async fn install_ghidra(version: Option<String>, target_dir: PathBuf) -> Result<PathBuf> {
    // Resolve version and get download URL
    let (download_url, filename, tag) = resolve_version_url(version).await?;

    println!("Installing Ghidra {} to: {}", tag, target_dir.display());

    // Download the zip file
    let zip_path = target_dir.join(&filename);
    download_file(&download_url, &zip_path).await?;

    // Extract the zip
    let install_path = extract_zip(&zip_path, &target_dir)?;

    // Cleanup zip file
    if let Err(e) = std::fs::remove_file(&zip_path) {
        println!("⚠ Could not remove zip file: {}", e);
    }

    Ok(install_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a release with the given asset names for selection tests.
    fn release_with_assets(names: &[&str]) -> GithubRelease {
        GithubRelease {
            tag_name: "Ghidra_12.1.4_build".to_string(),
            assets: names
                .iter()
                .map(|name| GithubAsset {
                    name: name.to_string(),
                    browser_download_url: format!("https://example.com/{}", name),
                    size: 42,
                })
                .collect(),
        }
    }

    #[test]
    fn test_ghidra_min_java_defaults() {
        // Unknown install dir falls back to the documented default floor.
        let min = crate::ghidra::java::ghidra_min_java(std::path::Path::new("/nonexistent"));
        assert_eq!(min, crate::ghidra::java::DEFAULT_MIN_JAVA);
    }

    #[test]
    fn select_zip_asset_prefers_binary_zip() {
        // The source archive and non-zip assets are skipped for the binary zip.
        let release = release_with_assets(&[
            "ghidra_12.1.4_PUBLIC_20250602_src.zip",
            "ghidra_12.1.4_PUBLIC_20250602.zip.sha256",
            "ghidra_12.1.4_PUBLIC_20250602.zip",
        ]);
        let asset = select_zip_asset(&release).expect("a binary zip asset");
        assert_eq!(asset.name, "ghidra_12.1.4_PUBLIC_20250602.zip");
    }

    #[test]
    fn select_zip_asset_errors_without_binary_zip() {
        // A release carrying only source archives has nothing to install.
        let release = release_with_assets(&["ghidra_12.1.4_PUBLIC_20250602_src.zip"]);
        assert!(select_zip_asset(&release).is_err());
    }

    #[test]
    fn extract_zip_with_preserves_layout_modes_and_reports_progress() {
        use std::io::Write as _;

        // Build a tiny release-shaped zip: a root dir with an executable
        // support/analyzeHeadless inside it.
        let staging = tempfile::tempdir().expect("a staging dir");
        let zip_path = staging.path().join("ghidra_test.zip");
        {
            let file = File::create(&zip_path).expect("a zip file");
            let mut writer = zip::ZipWriter::new(file);
            let dir_options: zip::write::FileOptions = Default::default();
            writer
                .add_directory("ghidra_1.0_PUBLIC/support/", dir_options)
                .expect("the support dir");
            let exe_options = zip::write::FileOptions::default().unix_permissions(0o755);
            writer
                .start_file("ghidra_1.0_PUBLIC/support/analyzeHeadless", exe_options)
                .expect("the headless script");
            writer.write_all(b"#!/bin/sh\n").expect("script content");
            writer.finish().expect("a finished zip");
        }

        // Extract it and confirm the reported root, the layout, and progress.
        let target = tempfile::tempdir().expect("a target dir");
        let mut seen = Vec::new();
        let root = extract_zip_with(&zip_path, target.path(), |done, total| {
            seen.push((done, total));
        })
        .expect("an extracted root");
        assert_eq!(root, target.path().join("ghidra_1.0_PUBLIC"));
        let headless = root.join("support").join("analyzeHeadless");
        assert!(headless.is_file());
        // The callback saw the up-front total and the final entry.
        assert_eq!(seen.first(), Some(&(0, 2)));
        assert_eq!(seen.last(), Some(&(2, 2)));

        // The executable bit survived extraction on unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&headless)
                .expect("metadata")
                .permissions();
            assert_eq!(mode.mode() & 0o111, 0o111, "analyzeHeadless is executable");
        }
    }

    #[test]
    fn extract_zip_with_errors_on_an_empty_archive() {
        // An empty archive has no root directory to report.
        let staging = tempfile::tempdir().expect("a staging dir");
        let zip_path = staging.path().join("empty.zip");
        {
            let file = File::create(&zip_path).expect("a zip file");
            let mut writer = zip::ZipWriter::new(file);
            writer.finish().expect("a finished zip");
        }
        let target = tempfile::tempdir().expect("a target dir");
        assert!(extract_zip_with(&zip_path, target.path(), |_, _| {}).is_err());
    }

    #[test]
    fn tag_urls_normalize_to_the_build_tag_shape() {
        // A bare version tries the real `_build` tag first, bare tag second.
        let (tagged, bare) = tag_urls("12.1.4");
        assert!(tagged.ends_with("/releases/tags/Ghidra_12.1.4_build"));
        assert!(bare.ends_with("/releases/tags/Ghidra_12.1.4"));
        // A user pasting the full tag is not double-suffixed.
        let (tagged, _) = tag_urls("11.3.2_build");
        assert!(tagged.ends_with("/releases/tags/Ghidra_11.3.2_build"));
    }

    #[test]
    fn extract_zip_with_rejects_multi_root_archives() {
        use std::io::Write as _;

        // A stray top-level file beside the release dir makes the install
        // root ambiguous, which previously misinstalled whichever entry came
        // first; now it is an error naming the roots.
        let staging = tempfile::tempdir().expect("a staging dir");
        let zip_path = staging.path().join("multi.zip");
        {
            let file = File::create(&zip_path).expect("a zip file");
            let mut writer = zip::ZipWriter::new(file);
            let options: zip::write::FileOptions = Default::default();
            writer
                .start_file("LICENSE", options)
                .expect("the stray file");
            writer.write_all(b"gpl").expect("stray content");
            writer
                .start_file("ghidra_1.0_PUBLIC/support/analyzeHeadless", options)
                .expect("the headless script");
            writer.write_all(b"#!/bin/sh").expect("script content");
            writer.finish().expect("a finished zip");
        }
        let target = tempfile::tempdir().expect("a target dir");
        let error = extract_zip_with(&zip_path, target.path(), |_, _| {})
            .expect_err("an ambiguous-root error");
        assert!(error.to_string().contains("single top-level directory"));
    }

    #[test]
    fn extract_zip_with_ignores_dot_prefixes_when_finding_the_root() {
        use std::io::Write as _;

        // `./`-prefixed entries resolve to the same root as unprefixed ones.
        let staging = tempfile::tempdir().expect("a staging dir");
        let zip_path = staging.path().join("dotted.zip");
        {
            let file = File::create(&zip_path).expect("a zip file");
            let mut writer = zip::ZipWriter::new(file);
            let options: zip::write::FileOptions = Default::default();
            writer
                .start_file("./ghidra_1.0_PUBLIC/support/analyzeHeadless", options)
                .expect("the headless script");
            writer.write_all(b"#!/bin/sh").expect("script content");
            writer.finish().expect("a finished zip");
        }
        let target = tempfile::tempdir().expect("a target dir");
        let root =
            extract_zip_with(&zip_path, target.path(), |_, _| {}).expect("an extracted root");
        assert_eq!(root, target.path().join("ghidra_1.0_PUBLIC"));
    }

    #[test]
    #[cfg(unix)]
    fn extract_zip_with_defers_directory_modes() {
        use std::io::Write as _;
        use std::os::unix::fs::PermissionsExt;

        // A read-only directory entry stored BEFORE its own children used to
        // make the children's File::create fail with EACCES; deferring the
        // directory modes lets the children extract and still lands the mode.
        let staging = tempfile::tempdir().expect("a staging dir");
        let zip_path = staging.path().join("readonly.zip");
        {
            let file = File::create(&zip_path).expect("a zip file");
            let mut writer = zip::ZipWriter::new(file);
            let readonly = zip::write::FileOptions::default().unix_permissions(0o555);
            writer
                .add_directory("ghidra_1.0_PUBLIC/support/", readonly)
                .expect("the read-only dir");
            let options: zip::write::FileOptions = Default::default();
            writer
                .start_file("ghidra_1.0_PUBLIC/support/analyzeHeadless", options)
                .expect("the headless script");
            writer.write_all(b"#!/bin/sh").expect("script content");
            writer.finish().expect("a finished zip");
        }
        let target = tempfile::tempdir().expect("a target dir");
        let root =
            extract_zip_with(&zip_path, target.path(), |_, _| {}).expect("an extracted root");
        // the child extracted despite the parent's read-only entry mode
        let support = root.join("support");
        assert!(support.join("analyzeHeadless").is_file());
        // and the directory's stored mode still landed afterwards
        let mode = std::fs::metadata(&support)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o555);
        // restore write access so the tempdir can clean itself up
        std::fs::set_permissions(&support, std::fs::Permissions::from_mode(0o755))
            .expect("a writable dir again");
    }
}

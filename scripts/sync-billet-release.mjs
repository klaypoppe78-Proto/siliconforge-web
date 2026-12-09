#!/usr/bin/env node
/**
 * Syncs Billet release metadata, direct download links, file sizes, release notes,
 * and SHA-256 checksums from klaypoppe78-Proto/siliconforge-releases into:
 *   - updates/billet.json
 *   - index.html (static fallback text & direct links)
 *
 * Requires Node.js 18+ (built-in fetch, zero external dependencies).
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_OWNER = 'klaypoppe78-Proto';
const REPO_NAME = 'siliconforge-releases';
const REPO_URL = `https://github.com/${REPO_OWNER}/${REPO_NAME}`;
const API_URL = `https://api.github.com/repos/${REPO_OWNER}/${REPO_NAME}/releases?per_page=20`;

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const manifestPath = path.join(rootDir, 'updates', 'billet.json');
const indexPath = path.join(rootDir, 'index.html');

function stripLeadingV(tag) {
  return String(tag || '').replace(/^v/i, '');
}

function withLeadingV(tag) {
  const clean = stripLeadingV(tag);
  return clean ? `v${clean}` : '';
}

function versionCodeFromSemver(ver) {
  const parts = stripLeadingV(ver).split('.').map((n) => parseInt(n, 10) || 0);
  const [major = 0, minor = 0, patch = 0] = parts;
  return major * 100 + minor * 10 + patch;
}

function formatBytes(bytes) {
  if (!bytes || Number.isNaN(bytes)) return '';
  const mb = bytes / (1024 * 1024);
  return mb >= 100 ? `${Math.round(mb)} MB` : `${mb.toFixed(1)} MB`;
}

function cleanDigest(digest) {
  if (typeof digest !== 'string') return '';
  return digest.replace(/^sha256:/i, '').trim().toUpperCase();
}

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function replaceTagText(html, attrName, value) {
  if (!value) return html;
  const escaped = escapeHtml(value);
  const regex = new RegExp(`(<[a-z0-9]+\\b[^>]*\\b${attrName}\\b[^>]*>)([\\s\\S]*?)(</[a-z0-9]+>)`, 'gi');
  return html.replace(regex, (_, open, _inner, close) => `${open}${escaped}${close}`);
}

function replaceHrefAttr(html, attrName, url) {
  if (!url) return html;
  const regex = new RegExp(`(<a\\b[^>]*\\b${attrName}\\b[^>]*\\bhref=")([^"]*)(")`, 'gi');
  return html.replace(regex, (_, pre, _old, quote) => `${pre}${url}${quote}`);
}

async function main() {
  const headers = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'siliconforge-web-release-sync',
  };
  if (process.env.GITHUB_TOKEN) {
    headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
  }

  const res = await fetch(API_URL, { headers });
  if (!res.ok) {
    throw new Error(`GitHub API error: HTTP ${res.status} ${res.statusText}`);
  }
  const releases = await res.json();
  if (!Array.isArray(releases)) {
    throw new Error('Unexpected GitHub API response (expected array of releases).');
  }

  const existing = fs.existsSync(manifestPath)
    ? JSON.parse(fs.readFileSync(manifestPath, 'utf8'))
    : {};

  let latest = null;
  const found = {
    windows_x64: null,
    linux_x64: null,
    android_arm64: null,
  };

  for (const rel of releases) {
    if (rel.draft || rel.prerelease) continue;
    if (!latest && rel.tag_name) latest = rel;

    for (const asset of rel.assets || []) {
      const name = asset.name || '';
      if (!found.windows_x64 && /\.exe$/i.test(name)) {
        found.windows_x64 = { asset, tag: rel.tag_name };
      } else if (!found.linux_x64 && /\.appimage$/i.test(name)) {
        found.linux_x64 = { asset, tag: rel.tag_name };
      } else if (!found.android_arm64 && /\.apk$/i.test(name)) {
        found.android_arm64 = { asset, tag: rel.tag_name };
      }
    }

    if (found.windows_x64 && found.linux_x64 && found.android_arm64) break;
  }

  if (!latest) {
    throw new Error(`No published releases found in ${REPO_OWNER}/${REPO_NAME}.`);
  }

  const latestVersion = stripLeadingV(latest.tag_name);
  const latestTag = withLeadingV(latestVersion);
  const majorLine = `v${latestVersion.split('.')[0] || '4'}.x`;
  const releaseDate = latest.published_at ? latest.published_at.slice(0, 10) : existing.release_date || '';
  const releaseName = latest.name || `Billet ${latestTag}`;
  const releaseUrl = latest.html_url || `${REPO_URL}/releases/tag/${latestTag}`;
  const notes = String(latest.body || '').replace(/\r\n/g, '\n').trim() || existing.notes || '';

  const manifest = {
    app: 'billet',
    display_name: 'Billet',
    repository: REPO_URL,
    latest_version: latestVersion,
    release_name: releaseName,
    release_url: releaseUrl,
    version_code: versionCodeFromSemver(latestVersion),
    release_date: releaseDate,
    notes,
    platform_versions: {
      windows_x64: found.windows_x64 ? stripLeadingV(found.windows_x64.tag) : existing.platform_versions?.windows_x64 || latestVersion,
      linux_x64: found.linux_x64 ? stripLeadingV(found.linux_x64.tag) : existing.platform_versions?.linux_x64 || latestVersion,
      android_arm64: found.android_arm64 ? stripLeadingV(found.android_arm64.tag) : existing.platform_versions?.android_arm64 || latestVersion,
    },
    sizes: {
      windows_x64: found.windows_x64?.asset.size ?? existing.sizes?.windows_x64 ?? null,
      linux_x64: found.linux_x64?.asset.size ?? existing.sizes?.linux_x64 ?? null,
      android_arm64: found.android_arm64?.asset.size ?? existing.sizes?.android_arm64 ?? null,
    },
    downloads: {
      windows_x64: found.windows_x64?.asset.browser_download_url || existing.downloads?.windows_x64 || '',
      linux_x64: found.linux_x64?.asset.browser_download_url || existing.downloads?.linux_x64 || '',
      android_arm64: found.android_arm64?.asset.browser_download_url || existing.downloads?.android_arm64 || '',
    },
    sha256: {
      windows_x64: cleanDigest(found.windows_x64?.asset.digest) || existing.sha256?.windows_x64 || '',
      linux_x64: cleanDigest(found.linux_x64?.asset.digest) || existing.sha256?.linux_x64 || '',
      android_arm64: cleanDigest(found.android_arm64?.asset.digest) || existing.sha256?.android_arm64 || '',
    },
  };

  fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');

  let html = fs.readFileSync(indexPath, 'utf8');
  html = replaceTagText(html, 'data-billet-version', latestTag);
  html = replaceTagText(html, 'data-billet-major-line', majorLine);
  html = replaceTagText(html, 'data-billet-release-name', releaseName);
  html = replaceTagText(html, 'data-billet-release-date', releaseDate);
  html = replaceTagText(html, 'data-billet-release-notes', notes);
  html = replaceHrefAttr(html, 'data-billet-latest-release-url', releaseUrl);

  if (manifest.downloads.windows_x64) {
    html = replaceHrefAttr(html, 'data-billet-windows', manifest.downloads.windows_x64);
    html = replaceTagText(html, 'data-billet-win-filename', found.windows_x64?.asset.name || path.basename(manifest.downloads.windows_x64));
    html = replaceTagText(html, 'data-billet-win-version', withLeadingV(manifest.platform_versions.windows_x64));
    html = replaceTagText(html, 'data-billet-win-size', formatBytes(manifest.sizes.windows_x64));
    html = replaceTagText(html, 'data-billet-sha256-win', manifest.sha256.windows_x64);
    html = html.replace(/(windows_x64:\s*')[^']*(')/, (_, pre, suf) => `${pre}${manifest.downloads.windows_x64}${suf}`);
  }

  if (manifest.downloads.linux_x64) {
    html = replaceHrefAttr(html, 'data-billet-linux', manifest.downloads.linux_x64);
    html = replaceTagText(html, 'data-billet-linux-filename', found.linux_x64?.asset.name || path.basename(manifest.downloads.linux_x64));
    html = replaceTagText(html, 'data-billet-linux-version', withLeadingV(manifest.platform_versions.linux_x64));
    html = replaceTagText(html, 'data-billet-linux-size', formatBytes(manifest.sizes.linux_x64));
    html = replaceTagText(html, 'data-billet-sha256-linux', manifest.sha256.linux_x64);
    html = html.replace(/(linux_x64:\s*')[^']*(')/, (_, pre, suf) => `${pre}${manifest.downloads.linux_x64}${suf}`);
  }

  if (manifest.downloads.android_arm64) {
    html = replaceHrefAttr(html, 'data-billet-android', manifest.downloads.android_arm64);
    html = replaceTagText(html, 'data-billet-android-filename', found.android_arm64?.asset.name || path.basename(manifest.downloads.android_arm64));
    html = replaceTagText(html, 'data-billet-android-version', withLeadingV(manifest.platform_versions.android_arm64));
    html = replaceTagText(html, 'data-billet-android-size', formatBytes(manifest.sizes.android_arm64));
    html = replaceTagText(html, 'data-billet-sha256-android', manifest.sha256.android_arm64);
    html = html.replace(/(android_arm64:\s*')[^']*(')/, (_, pre, suf) => `${pre}${manifest.downloads.android_arm64}${suf}`);
  }

  fs.writeFileSync(indexPath, html, 'utf8');
  console.log(`Synced Billet ${latestTag} (Win ${manifest.platform_versions.windows_x64}, Linux ${manifest.platform_versions.linux_x64}, Android ${manifest.platform_versions.android_arm64}).`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

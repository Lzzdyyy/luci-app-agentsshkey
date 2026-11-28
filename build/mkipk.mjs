#!/usr/bin/env node
// Build an installable OpenWrt .ipk for an arch=all LuCI application without the SDK.
// The package is plain data files, so a minimal tar writer is enough; the outer
// container defaults to the legacy gzip-tar layout for the widest opkg compatibility.
// Usage: node build/mkipk.mjs [--out file.ipk]   (default: archive to stdout)

import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const VERSION = '1.1.0-1';
const PKG = 'luci-app-agentsshkey';

// Source tree -> mount point inside the package image.
const TREES = [['root', ''], ['htdocs', '/www']];
// Files that must stay executable after installation.
const EXECUTABLE = new Set([
  '/usr/libexec/agentsshkey-expirer',
  '/usr/libexec/agentsshkey-rpc',
  '/usr/libexec/rpcd/agentsshkey',
  '/etc/init.d/agentsshkey',
  '/etc/uci-defaults/99-agentsshkey',
]);

function walk(dir, mount, out) {
  for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full, mount, out);
    } else if (entry.isFile()) {
      const rel = relative(ROOT, full).split('\\').join('/').split('/').slice(1).join('/');
      out.push({ full, dest: mount + '/' + rel });
    }
  }
  return out;
}

const dataFiles = [];
for (const [tree, mount] of TREES) walk(join(ROOT, tree), mount, dataFiles);
dataFiles.sort((a, b) => a.dest.localeCompare(b.dest));

const installedSize = Math.ceil(dataFiles.reduce((sum, f) => sum + statSync(f.full).size, 0) / 1024);

const control = [
  'Package: ' + PKG,
  'Version: ' + VERSION,
  'Depends: luci-base, dropbear',
  'Architecture: all',
  'Installed-Size: ' + installedSize,
  'Maintainer: MathGeniusCirno <25875574+Lzzdyyy@users.noreply.github.com>',
  'Section: luci',
  'Priority: optional',
  'License: MIT',
  'Source: https://github.com/Lzzdyyy/' + PKG,
  'SourceName: ' + PKG,
  'Description: Manage short-lived SSH keys that agents use to reach this router',
  '',
].join('\n');

// Run the uci-defaults hook immediately so the expiry service starts without a reboot.
const postinst = [
  '#!/bin/sh',
  '[ -n "${IPKG_INSTROOT}" ] || { ( . /etc/uci-defaults/99-agentsshkey ) && rm -f /etc/uci-defaults/99-agentsshkey; }',
  'exit 0',
  '',
].join('\n');

function octal(value, width) {
  return value.toString(8).padStart(width - 1, '0') + '\0';
}

function tarHeader(name, mode, size, type) {
  if (Buffer.byteLength(name) > 100) throw new Error('path too long for ustar: ' + name);
  const header = Buffer.alloc(512, 0);
  header.write(name, 0, 100, 'utf8');
  header.write(octal(mode, 8), 100, 8, 'ascii');
  header.write(octal(0, 8), 108, 8, 'ascii');
  header.write(octal(0, 8), 116, 8, 'ascii');
  header.write(octal(size, 12), 124, 12, 'ascii');
  header.write(octal(0, 12), 136, 12, 'ascii');
  header.write('        ', 148, 8, 'ascii');
  header.write(type, 156, 1, 'ascii');
  header.write('ustar\0', 257, 6, 'ascii');
  header.write('00', 263, 2, 'ascii');
  header.write('root', 265, 32, 'ascii');
  header.write('root', 297, 32, 'ascii');
  header.write(octal(0, 8), 329, 8, 'ascii');
  header.write(octal(0, 8), 337, 8, 'ascii');
  let sum = 0;
  for (const byte of header) sum += byte;
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');
  return header;
}

function tar(entries) {
  const chunks = [];
  for (const entry of entries) {
    chunks.push(tarHeader(entry.name, entry.mode, entry.body.length, entry.type || '0'));
    if (entry.body.length) {
      chunks.push(entry.body);
      const pad = (512 - (entry.body.length % 512)) % 512;
      if (pad) chunks.push(Buffer.alloc(pad, 0));
    }
  }
  chunks.push(Buffer.alloc(1024, 0));
  return Buffer.concat(chunks);
}

function ar(members) {
  const chunks = [Buffer.from('!<arch>\n', 'ascii')];
  for (const member of members) {
    const header = Buffer.alloc(60, 0x20);
    header.write(member.name, 0, 16, 'ascii');
    header.write('0', 16, 12, 'ascii');
    header.write('0', 28, 6, 'ascii');
    header.write('0', 34, 6, 'ascii');
    header.write('100644', 40, 8, 'ascii');
    header.write(String(member.body.length), 48, 10, 'ascii');
    header.write('\`\n', 58, 2, 'ascii');
    chunks.push(header, member.body);
    if (member.body.length % 2) chunks.push(Buffer.from('\n', 'ascii'));
  }
  return Buffer.concat(chunks);
}

const controlTar = gzipSync(tar([
  { name: './control', mode: 0o644, body: Buffer.from(control, 'utf8') },
  { name: './postinst', mode: 0o755, body: Buffer.from(postinst, 'utf8') },
]), { level: 9 });

const directories = new Set();
for (const file of dataFiles) {
  const parts = file.dest.split('/').filter(Boolean);
  let prefix = '';
  for (let i = 0; i < parts.length - 1; i++) {
    prefix += '/' + parts[i];
    directories.add(prefix);
  }
}

// opkg does not create missing parent directories, so ship them explicitly.
const dataTar = gzipSync(tar([
  ...[...directories].sort().map(dir => ({ name: '.' + dir + '/', mode: 0o755, type: '5', body: Buffer.alloc(0) })),
  ...dataFiles.map(file => ({
    name: '.' + file.dest,
    mode: EXECUTABLE.has(file.dest) ? 0o755 : 0o644,
    type: '0',
    body: readFileSync(file.full),
  })),
]), { level: 9 });

const debianBinary = { name: 'debian-binary', mode: 0o644, body: Buffer.from('2.0\n', 'utf8') };

// Classical layout: an outer gzip-compressed tar holding the member archives.
// Modern layouts use an ar container; some opkg builds accept only one of the two.
const legacy = gzipSync(tar([
  debianBinary,
  { name: './control.tar.gz', mode: 0o644, body: controlTar },
  { name: './data.tar.gz', mode: 0o644, body: dataTar },
]), { level: 9 });

// Legacy is the default: the opkg build shipped on recent OpenWrt firmwares rejects
// ar containers with "Malformed package file", while it does accept this layout.
const ipk = process.env.IPK_FORMAT === 'ar' ? ar([
  debianBinary,
  { name: 'control.tar.gz', body: controlTar },
  { name: 'data.tar.gz', body: dataTar },
]) : legacy;

const outIndex = process.argv.indexOf('--out');
if (outIndex > -1) {
  writeFileSync(process.argv[outIndex + 1], ipk);
  process.stderr.write('wrote ' + process.argv[outIndex + 1] + ' (' + ipk.length + ' bytes)\n');
} else {
  process.stdout.write(ipk);
  process.stderr.write('built ' + PKG + '_' + VERSION + '_all.ipk (' + ipk.length + ' bytes, ' + dataFiles.length + ' files)\n');
}
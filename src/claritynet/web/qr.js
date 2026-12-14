/* ClarityNet by LucidaraSoft (https://lucidarasoft.com). Author: Oshan Pitigala. SPDX-License-Identifier: Apache-2.0 */
/* ---------- QR codes, drawn here (no request to any other site) ----------
   Byte mode, error correction level M, versions 1 to 10 (up to 213 bytes: any link a phone needs). The steps follow
   ISO/IEC 18004: data bits, Reed-Solomon blocks, function patterns, the 8 masks scored, format and version bits. */
const QR_ECC = [0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26];      // level M: error correction codewords per block, by version
const QR_BLOCKS = [0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5];             // and the number of blocks
const QR_ALIGN = [[], [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50]];

/* Codewords a version holds in all (data and error correction). */
function qrRaw(ver) {
  let bits = (16 * ver + 128) * ver + 64;
  if (ver >= 2) {
    const n = Math.floor(ver / 7) + 2;
    bits -= (25 * n - 10) * n - 55;
    if (ver >= 7) bits -= 36;
  }
  return Math.floor(bits / 8);
}

/* Multiply in GF(256) with the QR polynomial 0x11D. */
function qrMul(x, y) {
  let z = 0;
  for (let i = 7; i >= 0; i--) {
    z = (z << 1) ^ ((z >>> 7) * 0x11d);
    z ^= ((y >>> i) & 1) * x;
  }
  return z & 0xff;
}

/* The Reed-Solomon error correction codewords of one block. */
function qrRS(data, degree) {
  const div = new Array(degree).fill(0);
  div[degree - 1] = 1;
  let root = 1;
  for (let i = 0; i < degree; i++) {
    for (let j = 0; j < degree; j++) {
      div[j] = qrMul(div[j], root);
      if (j + 1 < degree) div[j] ^= div[j + 1];
    }
    root = qrMul(root, 2);
  }
  const out = new Array(degree).fill(0);
  for (const b of data) {
    const f = b ^ out.shift();
    out.push(0);
    div.forEach((d, i) => { out[i] ^= qrMul(d, f); });
  }
  return out;
}

/* The final codeword sequence for these bytes in this version: data bits, padding, then blocks interleaved. */
function qrCodewords(bytes, ver) {
  const raw = qrRaw(ver), blocks = QR_BLOCKS[ver], ecc = QR_ECC[ver], size = raw - ecc * blocks;
  const bits = [];
  const put = (value, n) => { for (let i = n - 1; i >= 0; i--) bits.push((value >>> i) & 1); };
  put(4, 4);
  put(bytes.length, ver < 10 ? 8 : 16);
  bytes.forEach(b => put(b, 8));
  put(0, Math.min(4, size * 8 - bits.length));
  put(0, (8 - bits.length % 8) % 8);
  const data = [];
  for (let i = 0; i < bits.length; i += 8) data.push(bits.slice(i, i + 8).reduce((a, b) => a * 2 + b, 0));
  for (let pad = 0xec; data.length < size; pad ^= 0xec ^ 0x11) data.push(pad);
  const short = blocks - raw % blocks, shortLen = Math.floor(raw / blocks), parts = [];
  for (let i = 0, k = 0; i < blocks; i++) {
    const part = data.slice(k, k + shortLen - ecc + (i < short ? 0 : 1));
    k += part.length;
    parts.push([...part, ...(i < short ? [0] : []), ...qrRS(part, ecc)]);
  }
  const out = [];
  for (let i = 0; i < parts[0].length; i++)
    parts.forEach((part, j) => { if (i !== shortLen - ecc || j >= short) out.push(part[i]); });
  return out;
}

const QR_MASKS = [(x, y) => (x + y) % 2 === 0, (x, y) => y % 2 === 0, x => x % 3 === 0, (x, y) => (x + y) % 3 === 0,
  (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0, (x, y) => x * y % 2 + x * y % 3 === 0,
  (x, y) => (x * y % 2 + x * y % 3) % 2 === 0, (x, y) => ((x + y) % 2 + x * y % 3) % 2 === 0];

/* One QR symbol: rows of booleans (true = dark), modules[y][x]. */
function qrBuild(words, ver, mask) {
  const n = ver * 4 + 17, dark = [...Array(n)].map(() => new Array(n).fill(false)), fixed = [...Array(n)].map(() => new Array(n).fill(false));
  const set = (x, y, on) => { dark[y][x] = on; fixed[y][x] = true; };
  for (let i = 0; i < n; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
  for (const [cx, cy] of [[3, 3], [n - 4, 3], [3, n - 4]])
    for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++) {
      const x = cx + dx, y = cy + dy, d = Math.max(Math.abs(dx), Math.abs(dy));
      if (x >= 0 && x < n && y >= 0 && y < n) set(x, y, d !== 2 && d !== 4);
    }
  const at = QR_ALIGN[ver], last = at.length - 1;
  at.forEach((ay, i) => at.forEach((ax, j) => {
    if ((i === 0 && j === 0) || (i === 0 && j === last) || (i === last && j === 0)) return;
    for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) set(ax + dx, ay + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
  }));
  let rem = mask;                                              // format bits: level M (00) and the mask
  for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  const format = ((mask << 10) | rem) ^ 0x5412, bit = (v, i) => ((v >>> i) & 1) === 1;
  for (let i = 0; i <= 5; i++) set(8, i, bit(format, i));
  set(8, 7, bit(format, 6)); set(8, 8, bit(format, 7)); set(7, 8, bit(format, 8));
  for (let i = 9; i < 15; i++) set(14 - i, 8, bit(format, i));
  for (let i = 0; i < 8; i++) set(n - 1 - i, 8, bit(format, i));
  for (let i = 8; i < 15; i++) set(8, n - 15 + i, bit(format, i));
  set(8, n - 8, true);
  if (ver >= 7) {
    let r = ver;
    for (let i = 0; i < 12; i++) r = (r << 1) ^ ((r >>> 11) * 0x1f25);
    const v = (ver << 12) | r;
    for (let i = 0; i < 18; i++) { const a = n - 11 + i % 3, b = Math.floor(i / 3); set(a, b, bit(v, i)); set(b, a, bit(v, i)); }
  }
  let k = 0;
  for (let right = n - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < n; vert++) for (let j = 0; j < 2; j++) {
      const x = right - j, y = ((right + 1) & 2) === 0 ? n - 1 - vert : vert;
      if (fixed[y][x] || k >= words.length * 8) continue;
      dark[y][x] = bit(words[k >>> 3], 7 - (k & 7));
      k++;
    }
  }
  const flip = QR_MASKS[mask];
  for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (!fixed[y][x] && flip(x, y)) dark[y][x] = !dark[y][x];
  return dark;
}

/* How hard a symbol is to read (lower is better): long runs, 2x2 blocks, finder-like patterns, dark balance. */
function qrPenalty(m) {
  const n = m.length, lines = [...m, ...m.map((_, x) => m.map(row => row[x]))];
  let score = 0, dark = 0;
  for (const line of lines) {
    let run = 1;
    for (let i = 1; i <= n; i++) {
      if (i < n && line[i] === line[i - 1]) { run++; continue; }
      if (run >= 5) score += run - 2;
      run = 1;
    }
    const text = line.map(on => on ? 1 : 0).join("");
    score += 40 * ((text.match(/(?=10111010000|00001011101)/g) || []).length);
  }
  for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) {
    if (m[y][x]) dark++;
    if (x < n - 1 && y < n - 1 && m[y][x] === m[y][x + 1] && m[y][x] === m[y + 1][x] && m[y][x] === m[y + 1][x + 1]) score += 3;
  }
  return score + 10 * Math.floor(Math.abs(dark * 20 - n * n * 10) / (n * n));
}

/* The QR symbol of a text, with the best mask, or null when it is too long. */
function qrMatrix(text) {
  const bytes = [...new TextEncoder().encode(text)];
  const ver = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10].find(v => 4 + (v < 10 ? 8 : 16) + bytes.length * 8 <= (qrRaw(v) - QR_ECC[v] * QR_BLOCKS[v]) * 8);
  if (!ver) return null;
  const words = qrCodewords(bytes, ver);
  let best = null, bestScore = Infinity;
  for (let mask = 0; mask < 8; mask++) {
    const m = qrBuild(words, ver, mask), score = qrPenalty(m);
    if (score < bestScore) { best = m; bestScore = score; }
  }
  return best;
}

/* An SVG of the QR code, dark on white whatever the theme (phone cameras need that), with the quiet zone around it. */
function qrSVG(text, label) {
  const m = qrMatrix(text);
  if (!m) return "";
  const n = m.length;
  let d = "";
  m.forEach((row, y) => {
    for (let x = 0; x < n; x++) {
      if (!row[x]) continue;
      let run = 1;
      while (x + run < n && row[x + run]) run++;
      d += `M${x} ${y}h${run}v1h-${run}z`;
      x += run - 1;
    }
  });
  return `<svg class="qr" viewBox="-4 -4 ${n + 8} ${n + 8}" role="img" aria-label="${label}" shape-rendering="crispEdges"><rect x="-4" y="-4" width="${n + 8}" height="${n + 8}" fill="#fff"/><path d="${d}" fill="#000"/></svg>`;
}

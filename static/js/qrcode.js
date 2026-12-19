// ironpaste/static/js/qrcode.js
// Self-hosted ISO/IEC 18004 QR Code encoder (Byte mode, ECC Level M, Versions 1-15)
// Renders crisp pure-DOM SVG (zero innerHTML, zero external requests, CSP 'self' compliant).

const qrCodeUtils = (() => {
  const SVG_NS = 'http://www.w3.org/2000/svg';

  // ECC Level M block parameters for Versions 1..15:
  // [ecPerBlock, g1Blocks, g1DataCW, g2Blocks, g2DataCW]
  const ECC_M_TABLE = [
    null,
    [10, 1, 16, 0, 0],  // V1  (21x21)  16 data bytes
    [16, 1, 28, 0, 0],  // V2  (25x25)  28 data bytes
    [26, 1, 44, 0, 0],  // V3  (29x29)  44 data bytes
    [18, 2, 32, 0, 0],  // V4  (33x33)  64 data bytes
    [24, 2, 43, 0, 0],  // V5  (37x37)  86 data bytes
    [16, 4, 27, 0, 0],  // V6  (41x41) 108 data bytes
    [18, 4, 31, 0, 0],  // V7  (45x45) 124 data bytes
    [22, 2, 38, 2, 39], // V8  (49x49) 154 data bytes
    [22, 3, 36, 2, 37], // V9  (53x53) 182 data bytes
    [26, 4, 43, 1, 44], // V10 (57x57) 216 data bytes
    [30, 1, 50, 4, 51], // V11 (61x61) 254 data bytes
    [22, 6, 36, 2, 37], // V12 (65x65) 290 data bytes
    [22, 8, 37, 1, 38], // V13 (69x69) 334 data bytes
    [24, 4, 40, 5, 41], // V14 (73x73) 365 data bytes
    [24, 5, 41, 5, 42], // V15 (77x77) 415 data bytes
  ];

  // ISO/IEC 18004 Annex E alignment pattern center coordinates (V1..V15)
  const ALIGN_POSITIONS = [
    null,
    [],
    [6, 18],
    [6, 22],
    [6, 26],
    [6, 30],
    [6, 34],
    [6, 22, 38],
    [6, 24, 42],
    [6, 26, 46],
    [6, 28, 50],
    [6, 30, 54],
    [6, 32, 58],
    [6, 34, 62],
    [6, 26, 46, 66],
    [6, 26, 48, 70],
  ];

  // GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
  const GF_EXP = new Uint8Array(512);
  const GF_LOG = new Uint8Array(256);
  (() => {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      GF_EXP[i] = x;
      GF_LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) {
      GF_EXP[i] = GF_EXP[i - 255];
    }
  })();

  function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return GF_EXP[GF_LOG[a] + GF_LOG[b]];
  }

  function rsGeneratorPoly(degree) {
    let poly = [1];
    for (let i = 0; i < degree; i++) {
      const next = new Array(poly.length + 1).fill(0);
      const factor = GF_EXP[i];
      for (let j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], factor);
      }
      poly = next;
    }
    return poly;
  }

  function rsComputeRemainder(data, ecCount) {
    const gen = rsGeneratorPoly(ecCount);
    const rem = new Uint8Array(ecCount);
    for (let i = 0; i < data.length; i++) {
      const factor = data[i] ^ rem[0];
      for (let j = 0; j < ecCount - 1; j++) {
        rem[j] = rem[j + 1] ^ gfMul(gen[j + 1], factor);
      }
      rem[ecCount - 1] = gfMul(gen[ecCount], factor);
    }
    return rem;
  }

  function selectVersion(byteLength) {
    for (let v = 1; v < ECC_M_TABLE.length; v++) {
      const [, g1b, g1d, g2b, g2d] = ECC_M_TABLE[v];
      const totalDataCW = g1b * g1d + g2b * g2d;
      const countBits = v <= 9 ? 8 : 16;
      const neededBits = 4 + countBits + byteLength * 8;
      if (neededBits <= totalDataCW * 8) {
        return v;
      }
    }
    throw new Error('Text is too long to fit in a QR code.');
  }

  function encodeDataCodewords(bytes, version) {
    const [, g1b, g1d, g2b, g2d] = ECC_M_TABLE[version];
    const totalDataCW = g1b * g1d + g2b * g2d;
    const totalBits = totalDataCW * 8;
    const bits = [];

    function pushBits(val, len) {
      for (let i = len - 1; i >= 0; i--) {
        bits.push((val >>> i) & 1);
      }
    }

    // Mode indicator: Byte mode = 0100
    pushBits(0b0100, 4);
    // Character count indicator
    pushBits(bytes.length, version <= 9 ? 8 : 16);
    // Data bytes
    for (let i = 0; i < bytes.length; i++) {
      pushBits(bytes[i], 8);
    }
    // Terminator (up to 4 zero bits)
    const termLen = Math.min(4, totalBits - bits.length);
    pushBits(0, termLen);
    // Pad to byte boundary
    while (bits.length % 8 !== 0) {
      bits.push(0);
    }
    // Pad codewords 0xEC, 0x11 alternating
    const codewords = [];
    for (let i = 0; i < bits.length; i += 8) {
      let b = 0;
      for (let j = 0; j < 8; j++) {
        b = (b << 1) | bits[i + j];
      }
      codewords.push(b);
    }
    let padToggle = true;
    while (codewords.length < totalDataCW) {
      codewords.push(padToggle ? 0xec : 0x11);
      padToggle = !padToggle;
    }
    return codewords;
  }

  function buildInterleavedCodewords(dataCW, version) {
    const [ecPerBlock, g1b, g1d, g2b, g2d] = ECC_M_TABLE[version];
    const dataBlocks = [];
    const ecBlocks = [];
    let offset = 0;

    for (let i = 0; i < g1b; i++) {
      const blk = dataCW.slice(offset, offset + g1d);
      offset += g1d;
      dataBlocks.push(blk);
      ecBlocks.push(rsComputeRemainder(blk, ecPerBlock));
    }
    for (let i = 0; i < g2b; i++) {
      const blk = dataCW.slice(offset, offset + g2d);
      offset += g2d;
      dataBlocks.push(blk);
      ecBlocks.push(rsComputeRemainder(blk, ecPerBlock));
    }

    const result = [];
    const maxDataLen = Math.max(g1d, g2d);
    for (let col = 0; col < maxDataLen; col++) {
      for (let b = 0; b < dataBlocks.length; b++) {
        if (col < dataBlocks[b].length) {
          result.push(dataBlocks[b][col]);
        }
      }
    }
    for (let col = 0; col < ecPerBlock; col++) {
      for (let b = 0; b < ecBlocks.length; b++) {
        result.push(ecBlocks[b][col]);
      }
    }
    return result;
  }

  function computeFormatBits(eccLevelBits, maskPattern) {
    // ECC Level M = 00
    const data = (eccLevelBits << 3) | maskPattern;
    let rem = data << 10;
    const poly = 0x537;
    for (let i = 14; i >= 10; i--) {
      if ((rem >>> i) & 1) {
        rem ^= poly << (i - 10);
      }
    }
    return ((data << 10) | rem) ^ 0x5412;
  }

  function computeVersionBits(version) {
    let rem = version << 12;
    const poly = 0x1f25;
    for (let i = 17; i >= 12; i--) {
      if ((rem >>> i) & 1) {
        rem ^= poly << (i - 12);
      }
    }
    return (version << 12) | rem;
  }

  function createMatrix(version) {
    const size = version * 4 + 17;
    const modules = Array.from({ length: size }, () => new Uint8Array(size));
    const isFunc = Array.from({ length: size }, () => new Uint8Array(size));

    function setFunc(r, c, dark) {
      if (r >= 0 && r < size && c >= 0 && c < size) {
        modules[r][c] = dark ? 1 : 0;
        isFunc[r][c] = 1;
      }
    }

    // Finder patterns + 1-module white separator
    function drawFinder(top, left) {
      for (let dr = -1; dr <= 7; dr++) {
        for (let dc = -1; dc <= 7; dc++) {
          const r = top + dr;
          const c = left + dc;
          if (r < 0 || r >= size || c < 0 || c >= size) continue;
          const dist = Math.max(Math.abs(dr - 3), Math.abs(dc - 3));
          const dark = dist !== 2 && dist !== 4;
          setFunc(r, c, dark);
        }
      }
    }

    drawFinder(0, 0);
    drawFinder(0, size - 7);
    drawFinder(size - 7, 0);

    // Alignment patterns
    const coords = ALIGN_POSITIONS[version];
    for (let i = 0; i < coords.length; i++) {
      for (let j = 0; j < coords.length; j++) {
        const cr = coords[i];
        const cc = coords[j];
        // Skip overlaps with the three finder patterns
        if (
          (i === 0 && j === 0) ||
          (i === 0 && j === coords.length - 1) ||
          (i === coords.length - 1 && j === 0)
        ) {
          continue;
        }
        for (let dr = -2; dr <= 2; dr++) {
          for (let dc = -2; dc <= 2; dc++) {
            const dist = Math.max(Math.abs(dr), Math.abs(dc));
            setFunc(cr + dr, cc + dc, dist !== 1);
          }
        }
      }
    }

    // Timing patterns
    for (let i = 8; i < size - 8; i++) {
      setFunc(6, i, i % 2 === 0);
      setFunc(i, 6, i % 2 === 0);
    }

    // Dark module
    setFunc(size - 8, 8, true);

    // Reserve format info areas (filled after masking)
    for (let i = 0; i <= 8; i++) {
      if (i !== 6) {
        setFunc(8, i, false);
        setFunc(i, 8, false);
      }
    }
    for (let i = size - 8; i < size; i++) {
      setFunc(8, i, false);
      if (i !== size - 8) {
        setFunc(i, 8, false);
      }
    }

    // Version info areas for V7+
    if (version >= 7) {
      const vBits = computeVersionBits(version);
      for (let i = 0; i < 18; i++) {
        const bit = ((vBits >>> i) & 1) === 1;
        const a = Math.floor(i / 3);
        const b = size - 11 + (i % 3);
        setFunc(a, b, bit);
        setFunc(b, a, bit);
      }
    }

    return { size, modules, isFunc };
  }

  function placeDataBits(matrix, codewords) {
    const { size, modules, isFunc } = matrix;
    let bitIdx = 0;
    const totalBits = codewords.length * 8;
    let upward = true;

    for (let right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5; // Skip vertical timing column
      for (let vert = 0; vert < size; vert++) {
        const r = upward ? size - 1 - vert : vert;
        for (let j = 0; j < 2; j++) {
          const c = right - j;
          if (!isFunc[r][c]) {
            let dark = 0;
            if (bitIdx < totalBits) {
              dark = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
              bitIdx++;
            }
            modules[r][c] = dark;
          }
        }
      }
      upward = !upward;
    }
  }

  function maskCondition(mask, r, c) {
    switch (mask) {
      case 0: return (r + c) % 2 === 0;
      case 1: return r % 2 === 0;
      case 2: return c % 3 === 0;
      case 3: return (r + c) % 3 === 0;
      case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
      case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
      case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
      case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
      default: return false;
    }
  }

  function writeFormatInfo(modules, size, maskPattern) {
    // ECC Level M indicator = 0b00
    const fmt = computeFormatBits(0b00, maskPattern);

    // Top-left copy (MSB=14 down to LSB=0)
    const topLeftCoords = [
      [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
      [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
    ];
    for (let i = 0; i < 15; i++) {
      const bit = (fmt >>> (14 - i)) & 1;
      modules[topLeftCoords[i][0]][topLeftCoords[i][1]] = bit;
    }

    // Split copy (bottom-left vertical + top-right horizontal)
    for (let i = 0; i < 7; i++) {
      modules[size - 1 - i][8] = (fmt >>> (14 - i)) & 1;
    }
    for (let i = 0; i < 8; i++) {
      modules[8][size - 8 + i] = (fmt >>> (7 - i)) & 1;
    }
  }

  function applyMaskCopy(matrix, maskPattern) {
    const { size, modules, isFunc } = matrix;
    const copy = Array.from({ length: size }, (_, r) => {
      const row = new Uint8Array(size);
      for (let c = 0; c < size; c++) {
        row[c] = !isFunc[r][c] && maskCondition(maskPattern, r, c) ? modules[r][c] ^ 1 : modules[r][c];
      }
      return row;
    });
    writeFormatInfo(copy, size, maskPattern);
    return copy;
  }

  function computePenalty(grid, size) {
    let penalty = 0;

    // Rule 1: Runs of >= 5 identical modules in rows and columns
    for (let r = 0; r < size; r++) {
      let runVal = grid[r][0];
      let runLen = 1;
      for (let c = 1; c < size; c++) {
        if (grid[r][c] === runVal) {
          runLen++;
        } else {
          if (runLen >= 5) penalty += 3 + (runLen - 5);
          runVal = grid[r][c];
          runLen = 1;
        }
      }
      if (runLen >= 5) penalty += 3 + (runLen - 5);
    }
    for (let c = 0; c < size; c++) {
      let runVal = grid[0][c];
      let runLen = 1;
      for (let r = 1; r < size; r++) {
        if (grid[r][c] === runVal) {
          runLen++;
        } else {
          if (runLen >= 5) penalty += 3 + (runLen - 5);
          runVal = grid[r][c];
          runLen = 1;
        }
      }
      if (runLen >= 5) penalty += 3 + (runLen - 5);
    }

    // Rule 2: 2x2 blocks of identical color
    for (let r = 0; r < size - 1; r++) {
      for (let c = 0; c < size - 1; c++) {
        const v = grid[r][c];
        if (v === grid[r][c + 1] && v === grid[r + 1][c] && v === grid[r + 1][c + 1]) {
          penalty += 3;
        }
      }
    }

    // Rule 3: Finder-like patterns 1:1:3:1:1 with 4 light modules on either side
    const p1 = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0];
    const p2 = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1];
    for (let r = 0; r < size; r++) {
      for (let c = 0; c <= size - 11; c++) {
        let m1 = true;
        let m2 = true;
        for (let k = 0; k < 11; k++) {
          if (grid[r][c + k] !== p1[k]) m1 = false;
          if (grid[r][c + k] !== p2[k]) m2 = false;
        }
        if (m1 || m2) penalty += 40;
      }
    }
    for (let c = 0; c < size; c++) {
      for (let r = 0; r <= size - 11; r++) {
        let m1 = true;
        let m2 = true;
        for (let k = 0; k < 11; k++) {
          if (grid[r + k][c] !== p1[k]) m1 = false;
          if (grid[r + k][c] !== p2[k]) m2 = false;
        }
        if (m1 || m2) penalty += 40;
      }
    }

    // Rule 4: Dark/light ratio balance
    let darkCount = 0;
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (grid[r][c]) darkCount++;
      }
    }
    const percent = (darkCount * 100) / (size * size);
    const k = Math.floor(Math.abs(percent - 50) / 5);
    penalty += k * 10;

    return penalty;
  }

  /**
   * Generates a QR matrix { version, size, mask, grid } for the given UTF-8 text.
   */
  function encode(text) {
    const bytes = new TextEncoder().encode(text);
    const version = selectVersion(bytes.length);
    const dataCW = encodeDataCodewords(bytes, version);
    const allCW = buildInterleavedCodewords(dataCW, version);
    const matrix = createMatrix(version);
    placeDataBits(matrix, allCW);

    let bestMask = 0;
    let bestGrid = null;
    let bestPenalty = Infinity;

    for (let mask = 0; mask < 8; mask++) {
      const candidate = applyMaskCopy(matrix, mask);
      const pen = computePenalty(candidate, matrix.size);
      if (pen < bestPenalty) {
        bestPenalty = pen;
        bestMask = mask;
        bestGrid = candidate;
      }
    }

    return {
      version,
      size: matrix.size,
      mask: bestMask,
      grid: bestGrid,
    };
  }

  /**
   * Renders a pure-DOM <svg> QR Code into `container` with a 4-module quiet zone.
   */
  function renderSvgToElement(container, text, pixelSize = 220) {
    container.textContent = '';
    const { size, grid } = encode(text);
    const quiet = 4;
    const total = size + quiet * 2;

    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', `0 0 ${total} ${total}`);
    svg.setAttribute('width', String(pixelSize));
    svg.setAttribute('height', String(pixelSize));
    svg.setAttribute('role', 'img');
    svg.setAttribute('aria-label', 'QR Code for paste URL');
    svg.setAttribute('class', 'qr-svg');

    // Crisp white background (essential for scanners even in dark mode!)
    const bg = document.createElementNS(SVG_NS, 'rect');
    bg.setAttribute('width', String(total));
    bg.setAttribute('height', String(total));
    bg.setAttribute('fill', '#ffffff');
    svg.appendChild(bg);

    // Combine all dark modules into a single SVG path for speed & crispness
    const parts = [];
    for (let r = 0; r < size; r++) {
      for (let c = 0; c < size; c++) {
        if (grid[r][c]) {
          parts.push(`M${c + quiet},${r + quiet}h1v1h-1z`);
        }
      }
    }

    const path = document.createElementNS(SVG_NS, 'path');
    path.setAttribute('d', parts.join(''));
    path.setAttribute('fill', '#0f172a');
    svg.appendChild(path);

    container.appendChild(svg);
    return svg;
  }

  return {
    encode,
    renderSvgToElement,
    _internal: {
      ECC_M_TABLE,
      createMatrix,
      rsComputeRemainder,
      gfMul,
      GF_EXP,
    },
  };
})();

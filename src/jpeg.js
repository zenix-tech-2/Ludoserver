// Minimal JPEG sanitiser for support attachments: validates the segment structure and drops EXIF/XMP/ICC-adjacent metadata
// (APP1-APP13 and comments) so GPS and camera details never reach staff. Returns null when the file is not a well-formed JPEG.
export function stripJpeg(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 4 || buf[0] !== 0xff || buf[1] !== 0xd8) return null;
  const out = [buf.subarray(0, 2)];
  let i = 2;
  let sawFrame = false;
  while (i < buf.length) {
    if (buf[i] !== 0xff) return null;
    while (buf[i + 1] === 0xff) i++; // fill bytes
    const marker = buf[i + 1];
    if (marker === undefined) return null;
    if (marker === 0xd9) {
      out.push(buf.subarray(i, i + 2));
      return sawFrame ? Buffer.concat(out) : null;
    }
    if ((marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) {
      out.push(buf.subarray(i, i + 2));
      i += 2;
      continue;
    }
    if (i + 4 > buf.length) return null;
    const len = buf.readUInt16BE(i + 2);
    if (len < 2 || i + 2 + len > buf.length) return null;
    if ((marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc)) sawFrame = true;
    if (marker === 0xda) {
      // start of scan: the entropy-coded data runs to the end of the file; keep it untouched
      out.push(buf.subarray(i));
      return sawFrame ? Buffer.concat(out) : null;
    }
    const metadata = (marker >= 0xe1 && marker <= 0xed) || marker === 0xfe;
    if (!metadata) out.push(buf.subarray(i, i + 2 + len));
    i += 2 + len;
  }
  return null;
}

import fs from 'fs';
import path from 'path';
import { execFileSync } from 'child_process';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

const sourceImgPath = path.join(rootDir, 'electron', 'icon.png');
const outIcoPath = path.join(rootDir, 'electron', 'icon.ico');
const outPngPath = path.join(rootDir, 'electron', 'icon.png');
const publicPngPath = path.join(rootDir, 'public', 'icon.png');
const tempDir = path.join(rootDir, 'scripts', 'temp_icon_frames');

if (!fs.existsSync(tempDir)) {
  fs.mkdirSync(tempDir, { recursive: true });
}

console.log('[*] Generating real multi-resolution Windows .ICO and true .PNG files from cyber shield artwork...');

// Use PowerShell + System.Drawing to render high-quality resized PNGs for Windows
const psScript = `
Add-Type -AssemblyName System.Drawing
$src = [System.Drawing.Bitmap]::FromFile('${sourceImgPath.replace(/\\/g, '\\\\')}')
$sizes = @(256, 128, 64, 48, 32, 16)

# Save master 512x512 PNG
$master = New-Object System.Drawing.Bitmap 512, 512
$g = [System.Drawing.Graphics]::FromImage($master)
$g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
$g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
$g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
$g.DrawImage($src, 0, 0, 512, 512)
$g.Dispose()
$master.Save('${path.join(tempDir, 'master.png').replace(/\\/g, '\\\\')}', [System.Drawing.Imaging.ImageFormat]::Png)
$master.Dispose()

foreach ($sz in $sizes) {
    $bmp = New-Object System.Drawing.Bitmap $sz, $sz
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.DrawImage($src, 0, 0, $sz, $sz)
    $g.Dispose()
    $outPath = "${tempDir.replace(/\\/g, '\\\\')}\\frame_$sz.png"
    $bmp.Save($outPath, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
}
$src.Dispose()
Write-Host "EXPORTED_FRAMES"
`;

execFileSync('powershell', ['-NoProfile', '-Command', psScript]);

// Overwrite electron/icon.png and public/icon.png with genuine 512x512 PNGs
const masterPng = fs.readFileSync(path.join(tempDir, 'master.png'));
fs.writeFileSync(outPngPath, masterPng);
fs.writeFileSync(publicPngPath, masterPng);
console.log(`[*] Master PNG written (512x512, ${masterPng.length} bytes, Magic: ${masterPng.slice(0, 4).toString('hex')})`);

// Now assemble Microsoft compliant multi-frame Windows .ICO
// Standard sizes: 256, 128, 64, 48, 32, 16
const sizes = [256, 128, 64, 48, 32, 16];
const frames = sizes.map((sz) => {
  const buf = fs.readFileSync(path.join(tempDir, `frame_${sz}.png`));
  return {
    width: sz === 256 ? 0 : sz,
    height: sz === 256 ? 0 : sz,
    size: buf.length,
    buffer: buf,
  };
});

const headerSize = 6;
const dirEntrySize = 16;
const totalHeaderSize = headerSize + frames.length * dirEntrySize;

let currentOffset = totalHeaderSize;
const dirEntries = [];

for (const f of frames) {
  const entry = Buffer.alloc(16);
  entry.writeUInt8(f.width, 0); // bWidth
  entry.writeUInt8(f.height, 1); // bHeight
  entry.writeUInt8(0, 2); // bColorCount (0 for >= 8bpp)
  entry.writeUInt8(0, 3); // bReserved
  entry.writeUInt16LE(1, 4); // wPlanes
  entry.writeUInt16LE(32, 6); // wBitCount (32-bit ARGB)
  entry.writeUInt32LE(f.size, 8); // dwBytesInRes
  entry.writeUInt32LE(currentOffset, 12); // dwImageOffset

  dirEntries.push(entry);
  currentOffset += f.size;
}

const icoHeader = Buffer.alloc(6);
icoHeader.writeUInt16LE(0, 0); // idReserved
icoHeader.writeUInt16LE(1, 2); // idType = 1 (Icon)
icoHeader.writeUInt16LE(frames.length, 4); // idCount

const fullIco = Buffer.concat([
  icoHeader,
  ...dirEntries,
  ...frames.map((f) => f.buffer),
]);

fs.writeFileSync(outIcoPath, fullIco);
console.log(`[*] Compliant multi-resolution Windows ICO written to: ${outIcoPath}`);
console.log(`    Total ICO Size: ${fullIco.length} bytes with ${frames.length} frames (256, 128, 64, 48, 32, 16)`);

// Clean up temp frames
try {
  fs.rmSync(tempDir, { recursive: true, force: true });
} catch {}


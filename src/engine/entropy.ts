/**
 * Shannon Byte Entropy Analyzer
 * Calculates randomness of byte data on a 0.00 to 8.00 scale.
 * 
 * - Plain text / source code: ~3.5 - 5.0
 * - Compiled code / standard binaries: ~5.5 - 6.5
 * - Compressed archives (zip, gz): ~7.0 - 7.5
 * - Heavily packed or encrypted malware / ransomware payloads: ~7.2 - 8.0
 */

export function calculateShannonEntropy(data: Uint8Array): number {
  const len = data.length;
  if (len === 0) return 0;

  const frequencies = new Uint32Array(256);
  for (let i = 0; i < len; i++) {
    frequencies[data[i]]++;
  }

  let entropy = 0;
  for (let i = 0; i < 256; i++) {
    const count = frequencies[i];
    if (count > 0) {
      const p = count / len;
      entropy -= p * Math.log2(p);
    }
  }

  return Number(entropy.toFixed(3));
}

/**
 * Calculates sliding window entropy to detect embedded packed / encrypted shellcode pockets
 */
export function findHighEntropySections(data: Uint8Array, windowSize = 2048, threshold = 7.4): { offset: number; entropy: number }[] {
  if (data.length < windowSize) {
    const overall = calculateShannonEntropy(data);
    return overall >= threshold ? [{ offset: 0, entropy: overall }] : [];
  }

  const results: { offset: number; entropy: number }[] = [];
  const step = Math.max(windowSize, Math.floor(data.length / 10)); // sample across file

  for (let offset = 0; offset <= data.length - windowSize; offset += step) {
    const slice = data.subarray(offset, offset + windowSize);
    const ent = calculateShannonEntropy(slice);
    if (ent >= threshold) {
      results.push({ offset, entropy: ent });
    }
  }

  return results;
}

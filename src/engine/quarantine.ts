/**
 * AegisShield Quarantine Vault
 * Cryptographically isolates threats using AES-GCM 256-bit encryption in IndexedDB,
 * preventing accidental execution while allowing inspection and safe restoration.
 */

import type { QuarantineItem, ScanResult } from './types.ts';

const DB_NAME = 'AegisShield_Security_DB';
const STORE_NAME = 'quarantine_vault';
const DB_VERSION = 1;

function openDB(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);

    request.onupgradeneeded = (event) => {
      const db = (event.target as IDBOpenDBRequest).result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: 'id' });
      }
    };

    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

function bufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBuffer(base64: string): ArrayBuffer {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

/**
 * Derives a consistent AES-GCM key using Web Crypto
 */
async function getVaultEncryptionKey(salt: Uint8Array): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode('AegisShield-Isolated-Quarantine-Key-2026'),
    'PBKDF2',
    false,
    ['deriveKey']
  );

  return await crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt as BufferSource,
      iterations: 100000,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Encrypts and adds a suspicious/malicious file to the Quarantine Vault
 * Memory-safe & disk-safe: Prevents large Base64 dumps in browser IndexedDB
 */
export async function quarantineThreat(fileResult: ScanResult): Promise<QuarantineItem> {
  let encryptedBase64 = '';
  let ivStr = '';
  let saltStr = '';

  const isPhysicalDiskFile = Boolean(fileResult.path && (fileResult.path.includes(':\\') || fileResult.path.includes(':/')));

  // For physical Windows disk files, the physical AES-256 .quar vault on disk already isolates the binary.
  // We avoid storing full duplicate Base64 payloads in browser IndexedDB to prevent memory and disk bloating.
  if (!isPhysicalDiskFile) {
    let fileBuffer: ArrayBuffer | null = null;
    if (fileResult.fileObj) {
      if (fileResult.fileObj.size > 25 * 1024 * 1024) {
        // Enforce 25 MB max in-memory limit
        fileBuffer = null;
      } else {
        fileBuffer = await fileResult.fileObj.arrayBuffer();
      }
    } else if (fileResult.fileHandle) {
      const f = await fileResult.fileHandle.getFile();
      if (f.size > 25 * 1024 * 1024) {
        fileBuffer = null;
      } else {
        fileBuffer = await f.arrayBuffer();
      }
    }

    if (fileBuffer && fileBuffer.byteLength > 0) {
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const key = await getVaultEncryptionKey(salt);
      const encrypted = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv },
        key,
        fileBuffer
      );
      encryptedBase64 = bufferToBase64(encrypted);
      ivStr = bufferToBase64(iv.buffer);
      saltStr = bufferToBase64(salt.buffer);
    }
  }

  const item: QuarantineItem = {
    id: `quar-${Date.now()}-${Math.random().toString(36).substring(2, 7)}`,
    name: fileResult.name,
    originalPath: fileResult.path,
    quarantineDate: Date.now(),
    threatName: fileResult.threatName || 'Unknown Threat',
    riskScore: fileResult.riskScore,
    sha256: fileResult.sha256,
    size: fileResult.size,
    encryptedBase64,
    iv: ivStr,
    salt: saltStr,
    fileExtension: fileResult.extension,
  };

  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    const store = tx.objectStore(STORE_NAME);
    const request = store.put(item);

    request.onsuccess = () => resolve(item);
    request.onerror = () => reject(request.error);
  });
}

/**
 * Retrieves all items in the Quarantine Vault
 */
export async function getQuarantinedItems(): Promise<QuarantineItem[]> {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readonly');
    const store = tx.objectStore(STORE_NAME);
    const request = store.getAll();

    request.onsuccess = () => resolve(request.result || []);
    request.onerror = () => reject(request.error);
  });
}

/**
 * Restores (decrypts) a quarantined file and triggers safe download
 */
export async function restoreQuarantinedItem(item: QuarantineItem): Promise<Blob> {
  const saltBuffer = new Uint8Array(base64ToBuffer(item.salt));
  const ivBuffer = new Uint8Array(base64ToBuffer(item.iv));
  const encryptedBuffer = base64ToBuffer(item.encryptedBase64);

  const key = await getVaultEncryptionKey(saltBuffer);
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: ivBuffer },
    key,
    encryptedBuffer
  );

  return new Blob([decrypted], { type: 'application/octet-stream' });
}

/**
 * Permanently deletes an item from Quarantine Vault
 */
export async function purgeQuarantinedItem(id: string): Promise<void> {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    const store = tx.objectStore(STORE_NAME);
    const request = store.delete(id);

    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
  });
}

/**
 * Clears all items in Quarantine Vault (both IndexedDB and Physical Windows Disk Vault)
 */
export async function clearAllQuarantine(): Promise<void> {
  // 1. Purge physical vault on Windows disk
  try {
    await fetch('/api/windows/quarantine/purge-all', { method: 'POST' });
  } catch {}

  // 2. Clear browser IndexedDB store
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite');
    const store = tx.objectStore(STORE_NAME);
    const request = store.clear();

    request.onsuccess = () => resolve();
    request.onerror = () => reject(request.error);
  });
}

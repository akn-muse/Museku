import { invoke } from "@tauri-apps/api/core";

export type VpsMode = "direct" | "socks5" | "http" | "ssh" | "vless" | "vmess";

export interface VpsProfile {
  id: string;
  name: string;
  mode: VpsMode;
  host?: string;
  port?: number;
  username?: string;
  /** Encrypted at rest (never persisted in plaintext) */
  encryptedPassword?: string;
  /** Encrypted VMess/VLESS URI at rest (never persisted in plaintext) */
  encryptedSecretUri?: string;
  localProxyPort: number; // default 1080 for Xray/sing-box in-app routing
  createdAt: number;
}

export interface VpsConnectionState {
  activeProfileId: string | null;
  status: "disconnected" | "connecting" | "connected" | "error";
  egressIp: string | null;
  errorMessage: string | null;
  lastTestedAt: number | null;
}

const STORAGE_KEY_PROFILES = "museku.vps.profiles.v1";
const STORAGE_KEY_ACTIVE = "museku.vps.activeProfileId.v1";
const STORAGE_KEY_ENC_KEY = "museku.vps.deviceKey.v1";

async function getDeviceCryptoKey(): Promise<CryptoKey> {
  let rawB64 = localStorage.getItem(STORAGE_KEY_ENC_KEY);
  if (!rawB64) {
    const raw = crypto.getRandomValues(new Uint8Array(32));
    rawB64 = btoa(String.fromCharCode(...raw));
    localStorage.setItem(STORAGE_KEY_ENC_KEY, rawB64);
  }
  const keyBytes = Uint8Array.from(atob(rawB64), (c) => c.charCodeAt(0));
  return crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

export async function encryptVpsSecret(plaintext: string): Promise<string> {
  if (!plaintext) return "";
  const key = await getDeviceCryptoKey();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encoded = new TextEncoder().encode(plaintext);
  const cipher = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, encoded);
  const combined = new Uint8Array(iv.length + cipher.byteLength);
  combined.set(iv, 0);
  combined.set(new Uint8Array(cipher), iv.length);
  return btoa(String.fromCharCode(...combined));
}

export async function decryptVpsSecret(ciphertextB64: string): Promise<string> {
  if (!ciphertextB64) return "";
  const key = await getDeviceCryptoKey();
  const combined = Uint8Array.from(atob(ciphertextB64), (c) => c.charCodeAt(0));
  const iv = combined.slice(0, 12);
  const data = combined.slice(12);
  const plainBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, data);
  return new TextDecoder().decode(plainBuf);
}

export function loadVpsProfiles(): VpsProfile[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY_PROFILES);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function saveVpsProfiles(profiles: VpsProfile[]): void {
  localStorage.setItem(STORAGE_KEY_PROFILES, JSON.stringify(profiles));
}

export function getActiveVpsProfileId(): string | null {
  return localStorage.getItem(STORAGE_KEY_ACTIVE);
}

export function setActiveVpsProfileId(id: string | null): void {
  if (id) {
    localStorage.setItem(STORAGE_KEY_ACTIVE, id);
  } else {
    localStorage.removeItem(STORAGE_KEY_ACTIVE);
  }
}

/**
 * Returns the local in-app proxy URL (e.g. socks5://127.0.0.1:1080 for Xray/VMess/VLESS).
 * Traffic is routed only inside the app WebView, without requiring Android VPN permission.
 */
export function resolveInAppProxyUrl(profile: VpsProfile): string | null {
  if (profile.mode === "direct") return null;
  if (profile.mode === "vmess" || profile.mode === "vless" || profile.mode === "ssh") {
    return `socks5://127.0.0.1:${profile.localProxyPort || 1080}`;
  }
  if (profile.mode === "socks5" && profile.host && profile.port) {
    return `socks5://${profile.host}:${profile.port}`;
  }
  if (profile.mode === "http" && profile.host && profile.port) {
    return `http://${profile.host}:${profile.port}`;
  }
  return null;
}

/**
 * Connects the single active VPS route.
 * Fail-closed: if connection fails, it throws/returns error and NEVER silently falls back to direct.
 */
export async function connectVpsProfile(profile: VpsProfile): Promise<VpsConnectionState> {
  if (profile.mode === "direct") {
    await disconnectVpsRoute();
    setActiveVpsProfileId(profile.id);
    return {
      activeProfileId: profile.id,
      status: "connected",
      egressIp: null,
      errorMessage: null,
      lastTestedAt: Date.now(),
    };
  }

  try {
    const secretUri = profile.encryptedSecretUri
      ? await decryptVpsSecret(profile.encryptedSecretUri)
      : undefined;
    const password = profile.encryptedPassword
      ? await decryptVpsSecret(profile.encryptedPassword)
      : undefined;

    await invoke("start_vps_route", {
      payload: {
        id: profile.id,
        mode: profile.mode,
        host: profile.host,
        port: profile.port,
        username: profile.username,
        password,
        secretUri,
        localProxyPort: profile.localProxyPort || 1080,
      },
    });

    setActiveVpsProfileId(profile.id);
    return {
      activeProfileId: profile.id,
      status: "connected",
      egressIp: null,
      errorMessage: null,
      lastTestedAt: null,
    };
  } catch (err) {
    // Fail-closed: do NOT fall back to direct connection silently
    return {
      activeProfileId: profile.id,
      status: "error",
      egressIp: null,
      errorMessage: err instanceof Error ? err.message : String(err),
      lastTestedAt: null,
    };
  }
}

export async function disconnectVpsRoute(): Promise<void> {
  try {
    await invoke("stop_vps_route");
  } catch {
    // Ignore if backend command is not active
  }
  setActiveVpsProfileId(null);
}

export async function testVpsEgressIp(): Promise<string> {
  return invoke<string>("test_vps_egress_ip");
}

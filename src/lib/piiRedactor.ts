export interface RedactionResult {
  rawMessage: string;
  redactedMessage: string;
  redactedCount: number;
}

const EMAIL_REGEX = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const IPV4_REGEX = /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g;

// Matches Bearer tokens, JWTs, sk_live_/pk_live_/AIza/ghp_ prefixes, and key=value secret assignments
const SECRET_PREFIX_REGEX =
  /\b(?:sk_live_|sk_test_|pk_live_|pk_test_|ghp_[A-Za-z0-9]{8,}|AIza[0-9A-Za-z_-]{16,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9._-]{8,}(?:\.[A-Za-z0-9._-]*)?)[A-Za-z0-9._-]*/g;
const BEARER_REGEX = /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi;
const KV_SECRET_REGEX =
  /\b(token|api_key|apikey|secret|password|passwd|auth_ctx|tx_key|authorization)=([^\s,;]+)/gi;

export function redactPii(message: string): RedactionResult {
  let redactedCount = 0;
  let result = message;

  result = result.replace(EMAIL_REGEX, () => {
    redactedCount += 1;
    return '[REDACTED_EMAIL]';
  });

  result = result.replace(IPV4_REGEX, () => {
    redactedCount += 1;
    return '[REDACTED_IP]';
  });

  result = result.replace(BEARER_REGEX, () => {
    redactedCount += 1;
    return 'Bearer [REDACTED_SECRET]';
  });

  result = result.replace(SECRET_PREFIX_REGEX, () => {
    redactedCount += 1;
    return '[REDACTED_SECRET]';
  });

  result = result.replace(KV_SECRET_REGEX, (_match, key: string, val: string) => {
    if (val === '[REDACTED_SECRET]') return `${key}=${val}`;
    redactedCount += 1;
    return `${key}=[REDACTED_SECRET]`;
  });

  return {
    rawMessage: message,
    redactedMessage: result,
    redactedCount,
  };
}

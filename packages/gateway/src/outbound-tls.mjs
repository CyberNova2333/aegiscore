// SPDX-License-Identifier: AGPL-3.0-only
import { createSecureContext } from 'node:tls';

const tlsOptions = Object.freeze({
  minVersion: 'TLSv1.3',
  maxVersion: 'TLSv1.3',
  ecdhCurve: 'X25519MLKEM768',
  rejectUnauthorized: true,
});
let checked = false;

export function outboundTlsOptions(servername) {
  if (!checked) {
    try {
      createSecureContext(tlsOptions);
    } catch (cause) {
      throw new Error('Outbound HTTPS requires Node with native TLS 1.3/X25519MLKEM768 support.', { cause });
    }
    checked = true;
  }
  return servername ? { ...tlsOptions, servername } : tlsOptions;
}
